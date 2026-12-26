package control

import (
	"database/sql"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/renaesop/turing-wall/internal/logs"
	"github.com/renaesop/turing-wall/internal/policy"
)

const ttl = 7200

var denied = errors.New("action unavailable, expired or not approved by replay")

func (c *Control) ready(p logs.Profile, host string, now int64) bool {
	for _, s := range p.Sites {
		age := float64(now) - s.Newest
		if (host == "" || s.Host == host) && s.Days >= c.cfg.Days && s.Newest-s.Oldest >= float64(c.cfg.Days*logs.Day) && age >= 0 && age <= logs.ReviewHorizon {
			return true
		}
	}
	return false
}

func (c *Control) mode(p logs.Profile, host string, now int64) string {
	if c.cfg.Gateway == NginxLog || !c.ready(p, host, now) {
		return "shadow"
	}
	mode, err := get(c, "mode", "review")
	if c.cfg.Gateway == NginxAuth && mode == "autonomous" {
		return "shadow"
	}
	if err != nil || mode != "review" && mode != "autonomous" {
		return "shadow"
	}
	return mode
}

// Push sends a leased snapshot. A missing or mismatched acknowledgement is a failure.
func Push(admin string, rules []Rule, now int64, samples []Sample) error {
	payload := map[string]any{"until": now + 90, "rules": rules, "samples": samples}
	var result struct {
		Count *int `json:"count"`
	}
	if err := send("PUT", strings.TrimRight(admin, "/")+"/turing-wall/rules", "", payload, &result, 3*time.Second); err != nil {
		return err
	}
	if result.Count == nil || *result.Count != len(rules) {
		return errors.New("gateway did not acknowledge rules")
	}
	return nil
}

// Call with mu held. Publish only rules that still have a valid site baseline.
func (c *Control) sync(now int64) error {
	if c.cfg.Gateway == NginxLog {
		return nil
	}
	p, err := get(c, "profile", logs.Profile{})
	if err != nil {
		return err
	}
	rules, err := c.rules()
	if err != nil {
		return err
	}
	rules = slices.DeleteFunc(rules, func(r Rule) bool {
		return r.Expires <= now || r.Action != "shadow" && c.mode(p, r.Host, now) == "shadow"
	})
	var samples []Sample
	if c.cfg.Sampling {
		samples, err = get(c, "samples", []Sample{})
		if err != nil {
			return err
		}
		samples = slices.DeleteFunc(samples, func(s Sample) bool { return s.Expires <= now })
	}
	err = c.gateway.Replace(now, rules, samples)
	return errors.Join(err, put(c.db, "gateway", Gateway{err == nil, now}))
}

func (c *Control) clear(now int64, reason string) error {
	err := c.transact(func(tx *sql.Tx) error {
		if _, err := tx.Exec(`DELETE FROM rules;UPDATE events SET status='withdrawn' WHERE status IN ('active','pending');DELETE FROM kv WHERE k='samples'`); err != nil {
			return err
		}
		if err := put(tx, "mode", "shadow"); err != nil {
			return err
		}
		if err := put(tx, "hold", reason != "shadow"); err != nil {
			return err
		}
		return audit(tx, now, reason, "*")
	})
	if err != nil {
		return err
	}
	c.generation++
	return c.sync(now)
}

func (c *Control) Action(op, id string, now int64, auto bool) error {
	return c.decide(op, id, now, auto, "")
}

func (c *Control) decide(op, id string, now int64, auto bool, slackUser string) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.cfg.Gateway == NginxLog && (op == "mode" && id != "shadow" || op == "extend" || op == "block" || op == "challenge" || op == "shadow") {
		return denied
	}
	if c.cfg.Gateway == NginxAuth && (op == "challenge" || op == "mode" && id == "autonomous") {
		return denied
	}
	if auto && op != "challenge" && op != "shadow" {
		return denied
	}
	if op == "emergency" && id == "all" {
		return c.clear(now, "emergency")
	}
	if op == "mode" && id == "shadow" {
		return c.clear(now, "shadow")
	}
	p, err := get(c, "profile", logs.Profile{})
	if err != nil {
		return err
	}
	switch op {
	case "mode":
		if (id != "review" && id != "autonomous") || !c.ready(p, "", now) {
			return denied
		}
		c.generation++
		return c.transact(func(tx *sql.Tx) error {
			if err := put(tx, "hold", false); err != nil {
				return err
			}
			if err := put(tx, "mode", id); err != nil {
				return err
			}
			return audit(tx, now, "mode", id)
		})
	case "extend", "revoke":
		err = c.transact(func(tx *sql.Tx) error {
			if op == "revoke" {
				return retire(tx, id, "revoked", now)
			}
			r, err := tx.Exec("UPDATE rules SET expires=expires+? WHERE id=? AND expires>?", ttl, id, now)
			if err != nil {
				return err
			}
			if n, _ := r.RowsAffected(); n != 1 {
				return denied
			}
			return audit(tx, now, "extend", id)
		})
		if err != nil {
			return err
		}
		return c.sync(now)
	case "remove":
		set, err := c.benign(p)
		if err != nil {
			return err
		}
		for key := range set {
			if tag(key) == id {
				return c.transact(func(tx *sql.Tx) error { return override(tx, key, false, now) })
			}
		}
		return denied
	case "challenge", "block", "benign", "shadow":
		if op == "shadow" && !auto {
			return denied
		}
	default:
		return denied
	}
	held, err := get(c, "hold", false)
	if err != nil {
		return err
	}
	if held && op != "benign" {
		return denied
	}
	es, err := c.events(id)
	if err != nil {
		return err
	}
	if len(es) != 1 || id == "" {
		return denied
	}
	e := es[0]
	g := e.Group
	if op == "benign" && (e.Status == "pending" || e.Status == "alert" || e.Status == "needs_review") {
		return c.transact(func(tx *sql.Tx) error {
			if err := override(tx, g.Key, true, now); err != nil {
				return err
			}
			_, err := tx.Exec("UPDATE events SET status='benign' WHERE id=?", id)
			return err
		})
	}
	mode := c.mode(p, g.Host, now)
	if slackUser != "" && (op != "challenge" || mode != "review") {
		return denied
	}
	if !e.CanChallenge() || (op == "block" || auto && op == "challenge") && !e.StrongEvidence() {
		return denied
	}
	if op == "benign" || e.Status != "pending" || e.Replay == nil || !e.Replay.Passed || !e.Replay.Qualifies() || now < e.TS || now-e.TS > logs.ReviewHorizon ||
		(mode == "shadow" && op != "shadow") || auto && op == "challenge" && mode != "autonomous" || g.Host == "" {
		return denied
	}
	rule, err := policy.Parse(e.Expression, g.Host, nil)
	if err != nil {
		return denied
	}
	err = c.transact(func(tx *sql.Tx) error {
		var n int
		if err := tx.QueryRow("SELECT count(*) FROM rules").Scan(&n); err != nil {
			return err
		}
		if n >= 100 {
			return denied
		}
		result, err := tx.Exec(`INSERT OR IGNORE INTO rules(id,action,created,expires,host,expression) VALUES(?,?,?,?,?,?)`, id, op, now, now+ttl, g.Host, rule.Expression)
		if err != nil {
			return err
		}
		if n, _ := result.RowsAffected(); n != 1 {
			return denied
		}
		if _, err = tx.Exec("UPDATE events SET status='active' WHERE id=?", id); err != nil {
			return err
		}
		prefix := "manual/"
		if auto {
			prefix = "auto/"
		}
		if slackUser != "" {
			prefix = "slack/" + slackUser + "/"
		}
		return audit(tx, now, prefix+op, id)
	})
	if err != nil {
		return err
	}
	if err = c.sync(now); err != nil {
		rollback := c.transact(func(tx *sql.Tx) error { return retire(tx, id, "sync_failed", now) })
		return errors.Join(fmt.Errorf("gateway sync failed: %w", err), rollback, c.sync(now))
	}
	return nil
}

func retire(tx *sql.Tx, id, reason string, now int64) error {
	r, err := tx.Exec("DELETE FROM rules WHERE id=?", id)
	if err != nil {
		return err
	}
	if n, _ := r.RowsAffected(); n != 1 {
		return denied
	}
	if _, err = tx.Exec("UPDATE events SET status=? WHERE id=?", reason, id); err != nil {
		return err
	}
	return audit(tx, now, reason, id)
}

func (c *Control) Maintain(now int64) error {
	active, err := c.rules()
	if err != nil {
		return err
	}
	var hits map[string]logs.Hit
	var bad map[string]bool
	if len(active) > 0 {
		s, err := c.storage.Open(now, true)
		if err != nil {
			return err
		}
		hits, bad, err = s.Health()
		s.Close()
		if err != nil {
			return err
		}
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	active, err = c.rules()
	if err != nil {
		return err
	}
	for _, r := range active {
		if bad[r.Host] {
			return c.clear(now, "origin_5xx")
		}
	}
	profile, err := get(c, "profile", logs.Profile{})
	if err != nil {
		return err
	}
	err = c.transact(func(tx *sql.Tx) error {
		for _, r := range active {
			hit, ok := hits[r.ID]
			var err error
			switch {
			case now >= r.Expires:
				err = retire(tx, r.ID, "expired", now)
			case now-r.Created >= 1800 && !ok:
				err = retire(tx, r.ID, "idle", now)
			case r.Action != "shadow" && !c.ready(profile, r.Host, now):
				err = retire(tx, r.ID, "cold", now)
			case ok:
				_, err = tx.Exec("UPDATE rules SET hits=?,last_hit=? WHERE id=?", hit.Hits, hit.Last, r.ID)
			}
			if err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return err
	}
	return c.sync(now)
}
