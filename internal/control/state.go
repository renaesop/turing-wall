package control

import (
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"

	_ "github.com/mattn/go-sqlite3"
	"github.com/renaesop/turing-wall/internal/logs"
)

type Config struct {
	HeaderModelReview                                                                       bool
	Gateway, SocketDir                                                                      string
	WindowSeconds                                                                           int64
	SlackSecret, SlackTeam, PagerDutyKey                                                    string
	SlackApprovers                                                                          []string
	Token, LogDir, StateDB, Admin, Console, Webhook, WebhookKind, ModelURL, Model, ModelKey string
	Days, Top, Min                                                                          int
	Sampling                                                                                bool
	Scripts                                                                                 []string
}

type Control struct {
	cfg        Config
	storage    Storage
	gateway    GatewayAdapter
	db         *sql.DB
	mu         sync.Mutex // serialize decisions and all gateway replacements
	scans      sync.Mutex
	generation uint64 // protected by mu, invalidates in-flight reviews on operator changes
}

type Event struct {
	WriteReview                                              *WriteReview        `json:",omitempty"`
	WriteThreat, WriteOps, WriteJudge                        string              `json:",omitempty"`
	Earlier                                                  *logs.FamilyHistory `json:",omitempty"`
	ModelFailed                                              bool
	ID, Status, Reason, Summary, Expression, Red, Ops, Draft string
	TS                                                       int64
	ReviewMS                                                 int64
	Group                                                    logs.Group
	Paths                                                    []logs.PathCount
	Sequences                                                []logs.RouteSequence `json:",omitempty"`
	Assessment                                               *Assessment
	Arbitration                                              *float64
	ArbiterReason                                            string
	Confidence                                               float64
	Replay                                                   *logs.Replay
}
type Rule struct {
	ID         string `json:"rule_id"`
	Action     string `json:"action"`
	Expression string `json:"expression"`
	Expires    int64  `json:"expires"`
	Created    int64  `json:"-"`
	Host       string `json:"-"`
	Hits       int64  `json:"-"`
}
type Sample struct {
	logs.Key
	Expires int64 `json:"expires"`
}
type Gateway struct {
	OK bool
	TS int64
}
type Audit struct {
	TS                int64
	Operation, Target string
}

func New(cfg Config) (*Control, error) {
	gateway, err := cfg.gatewayAdapter()
	if err != nil {
		return nil, err
	}
	return NewWithAdapters(cfg, DuckDB{Dir: cfg.LogDir, WindowSeconds: cfg.WindowSeconds}, gateway)
}

func NewWithAdapters(cfg Config, storage Storage, gateway GatewayAdapter) (*Control, error) {
	if storage == nil || gateway == nil {
		return nil, errors.New("storage and gateway adapters are required")
	}
	if len(cfg.Token) < 24 {
		return nil, errors.New("ADMIN_TOKEN must contain at least 24 characters")
	}
	if cfg.Days < 7 || cfg.Days > 28 || cfg.Top < 1 || cfg.Top > 20 || cfg.Min < 5 {
		return nil, errors.New("invalid SHADOW_DAYS, TOP_N or MIN_REQUESTS")
	}
	if _, err := logs.WindowWidth(cfg.WindowSeconds); err != nil {
		return nil, err
	}
	if err := validateAlerts(cfg); err != nil {
		return nil, err
	}
	for _, dir := range []string{cfg.LogDir, filepath.Dir(cfg.StateDB)} {
		if err := os.MkdirAll(dir, 0700); err != nil {
			return nil, err
		}
	}
	db, err := sql.Open("sqlite3", cfg.StateDB)
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	_, err = db.Exec(`PRAGMA journal_mode=WAL;
 PRAGMA busy_timeout=5000;
 CREATE TABLE IF NOT EXISTS kv(k TEXT PRIMARY KEY, v TEXT NOT NULL);
 CREATE TABLE IF NOT EXISTS events(id TEXT PRIMARY KEY,ts INTEGER,payload TEXT,status TEXT);
 CREATE INDEX IF NOT EXISTS events_ts ON events(ts);
 CREATE TABLE IF NOT EXISTS rules(id TEXT PRIMARY KEY,action TEXT,created INTEGER,
 expires INTEGER,host TEXT,expression TEXT UNIQUE,hits INTEGER DEFAULT 0,last_hit INTEGER);
 CREATE TABLE IF NOT EXISTS overrides(host TEXT,ja4 TEXT,asn INTEGER,benign INTEGER,
 PRIMARY KEY(host,ja4,asn));
 CREATE TABLE IF NOT EXISTS audit(ts INTEGER,operation TEXT,target TEXT);`)
	if err != nil {
		db.Close()
		return nil, err
	}
	return &Control{db: db, cfg: cfg, storage: storage, gateway: gateway}, nil
}

func (c *Control) Close() error { return c.db.Close() }

type writer interface {
	Exec(string, ...any) (sql.Result, error)
}

func (c *Control) transact(fn func(*sql.Tx) error) error {
	tx, err := c.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err = fn(tx); err != nil {
		return err
	}
	return tx.Commit()
}

func get[T any](c *Control, key string, def T) (T, error) {
	var data string
	err := c.db.QueryRow("SELECT v FROM kv WHERE k=?", key).Scan(&data)
	if errors.Is(err, sql.ErrNoRows) {
		return def, nil
	}
	if err != nil {
		return def, err
	}
	var v T
	err = json.Unmarshal([]byte(data), &v)
	return v, err
}

func put(w writer, key string, v any) error {
	data, err := json.Marshal(v)
	if err != nil {
		return err
	}
	_, err = w.Exec("INSERT OR REPLACE INTO kv VALUES(?,?)", key, string(data))
	return err
}

func audit(w writer, now int64, op, target string) error {
	_, err := w.Exec("INSERT INTO audit VALUES(?,?,?)", now, op, target)
	return err
}

func (c *Control) events(id string) ([]Event, error) {
	q := "SELECT payload,status FROM events ORDER BY ts DESC,rowid DESC LIMIT 100"
	var args []any
	if id != "" {
		q = "SELECT payload,status FROM events WHERE id=?"
		args = []any{id}
	}
	rows, err := c.db.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var es []Event
	for rows.Next() {
		var e Event
		var data, status string
		if err := rows.Scan(&data, &status); err != nil {
			return nil, err
		}
		if err := json.Unmarshal([]byte(data), &e); err != nil {
			return nil, err
		}
		e.Status = status
		es = append(es, e)
	}
	return es, rows.Err()
}

func (c *Control) rules() ([]Rule, error) {
	rows, err := c.db.Query("SELECT id,action,created,expires,host,expression,hits FROM rules ORDER BY expires")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var rules []Rule
	for rows.Next() {
		var r Rule
		if err := rows.Scan(&r.ID, &r.Action, &r.Created, &r.Expires, &r.Host, &r.Expression, &r.Hits); err != nil {
			return nil, err
		}
		rules = append(rules, r)
	}
	return rules, rows.Err()
}

func (c *Control) benign(p logs.Profile) (map[logs.Key]logs.Fingerprint, error) {
	out := make(map[logs.Key]logs.Fingerprint)
	for _, fp := range p.Frequent {
		out[fp.Key] = fp
	}
	rows, err := c.db.Query("SELECT host,ja4,asn,benign FROM overrides")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var f logs.Fingerprint
		if err := rows.Scan(&f.Host, &f.JA4, &f.ASN, &f.Benign); err != nil {
			return nil, err
		}
		if f.Benign {
			out[f.Key] = f
		} else {
			delete(out, f.Key)
		}
	}
	return out, rows.Err()
}

func tag(k logs.Key) string { b, _ := json.Marshal(k); return fmt.Sprintf("%x", sha256.Sum256(b)) }
func override(tx *sql.Tx, k logs.Key, value bool, now int64) error {
	if k.JA4 == "" {
		return errors.New("missing fingerprint")
	}
	if _, err := tx.Exec("INSERT OR REPLACE INTO overrides VALUES(?,?,?,?)", k.Host, k.JA4, k.ASN, value); err != nil {
		return err
	}
	op := "remove"
	if value {
		op = "benign"
	}
	return audit(tx, now, op, tag(k))
}
