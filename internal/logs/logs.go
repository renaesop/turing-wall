// Package logs analyzes local gateway metadata in isolated, short-lived DuckDB snapshots.
package logs

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	_ "github.com/duckdb/duckdb-go/v2"
	"github.com/renaesop/turing-wall/internal/policy"
)

const (
	Day           = 86400
	Window        = 120
	ReviewHorizon = 1200 // Freshness and approval lifetime are independent of scan cadence.
)

type Key struct {
	Host  string `json:"host"`
	JA4   string `json:"ja4"`
	ASN   int64  `json:"asn"`
	Scope string `json:"scope,omitempty"`
}
type Group struct {
	Key
	N, IPs, Volume                                   int64
	Peak, Active, Span, DistinctRoutes, ClientErrors int64
	WindowSeconds                                    int64  `json:"window_seconds"`
	DominantMethod                                   string `json:"dominant_method"`
	MethodCount                                      int64  `json:"method_count"`
	HistoryCount                                     int64  `json:"history_count"`
	RecentCount                                      int64  `json:"recent_count"`
	DaysSeen                                         int64  `json:"days_seen"`
	DailyPeak                                        int64  `json:"daily_peak"`
	NeighboringErrors                                int64  `json:"neighboring_errors"`
	NeighboringFaults                                int64  `json:"neighboring_faults"`
	ServerErrors, Writes                             int64
	PriorN                                           int64 `json:"prior_n"`
	PriorWindows                                     int64 `json:"prior_windows"`
	Prior4xx                                         int64 `json:"prior_4xx"`
	Prior5xx                                         int64 `json:"prior_5xx"`
	PriorWrites                                      int64 `json:"prior_writes"`
	PriorPaths                                       int64 `json:"prior_paths"`
	MixedPaths                                       int64 `json:"mixed_paths"`
	MixedStatusPaths                                 int64 `json:"recovered_paths"`
	ResumedPaths                                     int64 `json:"resumed_paths"`
	DeniedThenOK                                     int64 `json:"denied_then_ok"`
	PriorFailureWindows                              int64 `json:"prior_failure_windows"`
	WritesAfterFailedRead                            int64 `json:"writes_after_failed_read"`
	WritesAfterParentDenial                          int64 `json:"writes_after_parent_denial"`
	CurrentLinkedWrites                              int64 `json:"current_linked_writes"`
	DirectoryWalk                                    bool  `json:"directory_walk"`
	Standard, Recurring, Cluster, Compact            bool
	Normal                                           float64
	Err, Baseline, Score                             float64
	Successful, Proportional                         bool
	SiteTotal                                        int64   `json:"site_total"`
	SiteNormal                                       float64 `json:"site_normal"`
	RouteTotal                                       int64   `json:"route_total"`
	BaseErr                                          float64 `json:"base_err"`
	Scan, Spread, Mismatch                           bool
	FailureRate                                      float64 `json:"failure_rate"`
	BaseFailureRate                                  float64 `json:"base_failure_rate"`
	ExcessErrors                                     bool    `json:"excess_errors"`
	ExcessLinked                                     bool    `json:"excess_linked"`
	Endpoint                                         string
}

func (g Group) IsFamily() bool { return strings.HasPrefix(g.Scope, FamilyPrefix) }

// HasProgression identifies ordered evidence for analyst review. A status
// change by itself is common, particularly with shared route templates.
func (g Group) HasProgression() bool {
	return !g.Compact && (g.CurrentLinkedWrites > 0 || g.DeniedThenOK > 0 ||
		(g.ResumedPaths > 0 && g.PriorFailureWindows >= 2 && g.Prior4xx > 0 && g.Prior5xx > 0))
}

// ReviewOnly excludes signals without independent, current-window evidence
// and groups whose new partition is intended only for investigation.
func (g Group) ReviewOnly() bool {
	return g.HasProgression() || (!g.Standard && (g.Recurring || g.Cluster)) || g.IsFamily() || g.Scope == Isolated
}

type Site struct {
	Host           string
	Oldest, Newest float64
	Days, Requests int
}
type Route struct {
	Host        string
	Path        string `json:"path_template"`
	QPS, Errors float64
}
type Fingerprint struct {
	Key
	Success float64
	Benign  bool
}
type Profile struct {
	Sites    []Site
	Routes   []Route
	Frequent []Fingerprint
}
type Trend struct{ Hour, Challenges, Blocks int64 }
type PathCount struct {
	Path  string `json:"path_template"`
	N     int
	First float64 `json:"first_seen"`
}
type Peer struct {
	IP            string `json:"client_ip"`
	Country, JA4H string
	N             int
}
type Evidence struct {
	Earlier   *FamilyHistory
	Sequences []RouteSequence
	Paths     []PathCount
	Statuses  map[int]int
	Peers     []Peer
}
type Replay struct {
	History, Cluster int64
	FP               int64 `json:"fp_hits"`
	TP               int64 `json:"tp_hits"`
	Passed           bool
}
type Hit struct {
	Hits int64
	Last float64
}
type Snapshot struct {
	db    *sql.DB
	End   int64
	width int64
	spill string
}

func (s *Snapshot) Close() { s.db.Close(); os.RemoveAll(s.spill) }

const columns = `ts VARCHAR, host VARCHAR, client_ip VARCHAR, "asn" UINTEGER, country VARCHAR,
 ja4 VARCHAR, ja4h VARCHAR, method VARCHAR, path VARCHAR, path_template VARCHAR,
 status USMALLINT, ua VARCHAR, matched_rule VARCHAR, action VARCHAR, "release" BOOLEAN, header_review VARCHAR`

// No schema inference on JSON bodies. Only approved columns reach the snapshot.
const jsonSchema = `{ts:'VARCHAR',host:'VARCHAR',client_ip:'VARCHAR','asn':'UINTEGER',
 country:'VARCHAR',ja4:'VARCHAR',ja4h:'VARCHAR',method:'VARCHAR',path:'VARCHAR',
 path_template:'VARCHAR',status:'USMALLINT',ua:'VARCHAR',matched_rule:'VARCHAR',
 action:'VARCHAR','release':'BOOLEAN',header_review:'VARCHAR'}`

func Open(dir string, end int64, recent bool) (*Snapshot, error) {
	return OpenWindow(dir, end, recent, Window)
}

// WindowWidth keeps zero-valued Go configs compatible. Each supported width
// partitions a UTC day exactly, including the seven historical comparisons.
func WindowWidth(seconds int64) (int64, error) {
	switch seconds {
	case 0:
		return Window, nil
	case 60, 120, 300, 600:
		return seconds, nil
	default:
		return 0, fmt.Errorf("analysis window must be 60, 120, 300 or 600 seconds")
	}
}

func OpenWindow(dir string, end int64, recent bool, seconds int64) (snap *Snapshot, err error) {
	width, err := WindowWidth(seconds)
	if err != nil {
		return nil, err
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	var jsons, parquets []string
	for _, e := range entries {
		if !e.Type().IsRegular() || strings.ContainsAny(e.Name(), "*?[]") {
			continue
		}
		info, err := e.Info()
		if err != nil {
			return nil, err
		}
		if info.Size() == 0 || recent && info.ModTime().Unix() < end-2100 {
			continue
		}
		path := filepath.Join(dir, e.Name())
		switch filepath.Ext(path) {
		case ".jsonl", ".ndjson", ".json":
			jsons = append(jsons, path)
		case ".parquet":
			parquets = append(parquets, path)
		}
	}
	db, err := sql.Open("duckdb", "?threads=2&memory_limit=768MB&autoload_known_extensions=false&autoinstall_known_extensions=false")
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	s := &Snapshot{db: db, End: end, width: width}
	defer func() {
		if err != nil {
			s.Close()
		}
	}()
	s.spill, err = os.MkdirTemp("", "tw-spill-")
	if err != nil {
		return nil, err
	}
	// This directory is private to the snapshot. Escape the path for DuckDB SET.
	if _, err = db.Exec(`SET temp_directory='` + strings.ReplaceAll(s.spill, "'", "''") + `';SET TimeZone='UTC';CREATE TEMP TABLE raw(` + columns + `)`); err != nil {
		return nil, err
	}
	if len(jsons) > 0 {
		if _, err = db.Exec(`INSERT INTO raw SELECT * FROM read_json(?,columns=`+jsonSchema+`,format='newline_delimited',ignore_errors=true,maximum_object_size=1048576)`, jsons); err != nil {
			return nil, err
		}
	}
	if len(parquets) > 0 {
		// Intersect by name so optional columns and unrelated fields can vary by file.
		rows, e := db.Query(`SELECT * FROM read_parquet(?,union_by_name=true) LIMIT 0`, parquets)
		if e != nil {
			return nil, e
		}
		names, e := rows.Columns()
		rows.Close()
		if e != nil {
			return nil, e
		}
		var selected []string
		for _, name := range names {
			switch name {
			case "ts", "host", "client_ip", "asn", "country", "ja4", "ja4h", "method", "path", "path_template", "status", "ua", "matched_rule", "action", "release", "header_review":
				selected = append(selected, `"`+name+`"`)
			}
		}
		if len(selected) > 0 {
			if _, err = db.Exec(`INSERT INTO raw BY NAME SELECT `+strings.Join(selected, ",")+` FROM read_parquet(?,union_by_name=true)`, parquets); err != nil {
				return nil, err
			}
		}
	}
	start := end - width
	low := start - 28*Day
	if recent {
		low = end - 2100
	}
	if _, err = db.Exec(`CREATE TEMP TABLE logs AS
 WITH src AS (SELECT coalesce(try_cast(ts AS DOUBLE),epoch(try_cast(ts AS TIMESTAMPTZ))) t,
 * EXCLUDE(ts,path),split_part(path,'?',1) path FROM raw)
 SELECT t AS ts,host,coalesce(ja4,'') ja4,coalesce(asn,0) AS "asn",
 coalesce(client_ip,'') client_ip,coalesce(ja4h,'') ja4h,coalesce(country,'') country,
 coalesce(method,'') AS "method",path,
 coalesce(nullif(split_part(path_template,'?',1),''),
 array_to_string(list_transform(string_split(path,'/'),lambda p:
 CASE WHEN regexp_full_match(p,'[0-9]+') OR contains(p,'@') THEN ':id'
 WHEN regexp_full_match(p,'(?i)[a-f0-9]{8}(-[a-f0-9]{4}){3}-[a-f0-9]{12}') THEN ':uuid'
 WHEN regexp_full_match(p,'(?i)[a-f0-9]{20,}') THEN ':hash' ELSE p END),'/')) path_template,
 status,left(coalesce(ua,''),100) ua,matched_rule,action,coalesce(release,false) AS "release",header_review
 FROM src WHERE t>=? AND t<? AND host<>'' AND path IS NOT NULL AND status BETWEEN 100 AND 599`, low, end); err != nil {
		return nil, err
	}
	_, err = db.Exec(fmt.Sprintf(`DROP TABLE raw;
 CREATE TEMP VIEW current_window AS SELECT * FROM logs WHERE ts>=%d;
 CREATE TEMP VIEW review_window AS SELECT *,'' AS scope FROM current_window;
 CREATE TEMP VIEW history AS SELECT * FROM logs WHERE ts>=%d AND ts<%d`, start, start-7*Day, start))
	if err != nil {
		return nil, err
	}
	return s, nil
}

func query[T any](s *Snapshot, q string, args ...any) ([]T, error) {
	rows, err := s.db.Query("SELECT to_json(t)::VARCHAR FROM ("+q+") AS t", args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var result []T
	for rows.Next() {
		var buf []byte
		var v T
		if err := rows.Scan(&buf); err != nil {
			return nil, err
		}
		if err := json.Unmarshal(buf, &v); err != nil {
			return nil, err
		}
		result = append(result, v)
	}
	return result, rows.Err()
}

func (s *Snapshot) Profile(days int) (p Profile, err error) {
	start := s.End - s.width
	p.Sites, err = query[Site](s, `SELECT host,min(ts) AS oldest,max(ts) AS newest,
 count(DISTINCT floor((ts-?)/86400)) FILTER(WHERE ts>=? AND ts<?) AS days,
 count(*) AS requests FROM logs GROUP BY host ORDER BY host`, start, start-int64(days)*Day, start)
	if err != nil {
		return
	}
	p.Routes, err = query[Route](s, `SELECT host,path_template,count(*)/604800.0 qps,avg((status between 400 and 499)::INT) errors
 FROM history GROUP BY host,path_template
 QUALIFY row_number() OVER(PARTITION BY host ORDER BY count(*) DESC,path_template)<=20
 ORDER BY host,qps DESC,path_template`)
	if err != nil {
		return
	}
	p.Frequent, err = query[Fingerprint](s, `SELECT host,ja4,asn,count(*) n,avg((status between 200 and 299)::INT) success
 FROM history WHERE ja4<>'' GROUP BY host,ja4,asn
 HAVING count(DISTINCT floor((ts-?)/86400))=7 AND success>0.95 ORDER BY n DESC`, start)
	return
}

func (s *Snapshot) Trends() ([]Trend, error) {
	return query[Trend](s, `SELECT floor(ts/3600)::BIGINT AS hour,
 count(*) FILTER (WHERE action='challenge') AS challenges,
 count(*) FILTER (WHERE action='block') AS blocks FROM logs
 WHERE ts>=? GROUP BY hour ORDER BY hour`, s.End-Day)
}

func (s *Snapshot) Groups(minimum int, scripts []string) ([]Group, error) {
	cutoff := s.End - s.width
	if _, err := s.db.Exec(routeScopes, cutoff, cutoff-Lookback, minimum); err != nil {
		return nil, err
	}
	if _, err := s.db.Exec(reviewWindow); err != nil {
		return nil, err
	}
	end := float64(s.End) - 0.000001
	return query[Group](s, anomalies, cutoff, cutoff-Lookback, s.width, minimum, end, cutoff-7*Day, end, s.width, scripts, minimum)
}

func (s *Snapshot) Evidence(k Key) (ev Evidence, err error) {
	args := []any{k.Host, k.JA4, k.ASN, k.Scope}
	const where = ` FROM review_window WHERE host=? AND ja4=? AND asn=? AND scope=? `
	// Break ties both before each cap and when displaying paths. The
	// presentation order has no meaning for requests sharing a timestamp.
	ev.Paths, err = query[PathCount](s, `SELECT * FROM (SELECT path_template,count(*) AS n,min(ts) AS first_seen`+where+`GROUP BY path_template ORDER BY n DESC,first_seen,path_template LIMIT 20) ORDER BY first_seen,path_template`, args...)
	if err != nil {
		return
	}
	counts, err := query[struct{ Status, N int }](s, `SELECT status,count(*) n`+where+`GROUP BY status ORDER BY n DESC,status LIMIT 12`, args...)
	if err != nil {
		return ev, err
	}
	ev.Statuses = map[int]int{}
	for _, r := range counts {
		ev.Statuses[r.Status] = r.N
	}
	if strings.HasPrefix(k.Scope, FamilyPrefix) {
		ev.Earlier, err = s.earlierFamily(k)
		if err != nil {
			return ev, err
		}
		ev.Sequences, err = s.sequences(k)
		if err != nil {
			return ev, err
		}
	}
	ev.Peers, err = query[Peer](s, `SELECT client_ip,country,ja4h,count(*) n`+where+`GROUP BY client_ip,country,ja4h ORDER BY n DESC,client_ip,country,ja4h LIMIT 4`, args...)
	return
}

// Qualifies uses integer thresholds so rounding cannot admit exact boundary
// values. The form below also avoids overflow for large denominators.
func (v Replay) Qualifies() bool {
	return v.History > 0 && v.Cluster > 0 && v.FP >= 0 && v.TP <= v.Cluster &&
		v.FP <= (v.History-1)/10000 && v.TP > (v.Cluster/10)*7+(v.Cluster%10)*7/10
}

func (s *Snapshot) Replay(r policy.Rule, k Key) (v Replay, err error) {
	test, args := r.SQL(false)
	stats := "SELECT count(*),count(*) FILTER(WHERE " + test + ") FROM "
	err = s.db.QueryRow(stats+"history WHERE host=?", append(args, k.Host)...).Scan(&v.History, &v.FP)
	if err != nil {
		return
	}
	err = s.db.QueryRow(stats+"review_window WHERE host=? AND ja4=? AND asn=? AND scope=?", append(args, k.Host, k.JA4, k.ASN, k.Scope)...).Scan(&v.Cluster, &v.TP)
	v.Passed = err == nil && v.Qualifies()
	return
}

func (s *Snapshot) Health() (map[string]Hit, map[string]bool, error) {
	hits, err := query[struct {
		ID string
		Hit
	}](s, `SELECT matched_rule AS id,max(ts) AS "last",count(*) hits FROM logs WHERE matched_rule<>'' AND ts>=? GROUP BY matched_rule`, s.End-1800)
	if err != nil {
		return nil, nil, err
	}
	unhealthy, err := query[Site](s, `SELECT host FROM logs WHERE ts>=? AND coalesce(action,'') NOT IN ('block','challenge') GROUP BY host HAVING count(*)>=20 AND avg((status>=500)::INT)>=0.05`, s.End-300)
	if err != nil {
		return nil, nil, err
	}
	h, bad := map[string]Hit{}, map[string]bool{}
	for _, v := range hits {
		h[v.ID] = v.Hit
	}
	for _, v := range unhealthy {
		bad[v.Host] = true
	}
	return h, bad, nil
}
