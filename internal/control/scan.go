package control

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"fmt"
	"log"
	"time"

	"github.com/renaesop/turing-wall/internal/logs"
	"github.com/renaesop/turing-wall/internal/policy"
)

// The live scanner and isolated evaluation share the same evidence,
// model and replay path. Decisions and persistence belong to the caller.
func (c *Control) analyze(s TrafficWindow, end int64, p logs.Profile, g logs.Group, m *policy.Mapping) (Event, error) {
	ev, err := s.Evidence(g.Key)
	if err != nil {
		return Event{}, err
	}
	summary, routes := summarize(g, ev, p, m)
	hash := sha256.Sum256([]byte(fmt.Sprint(end, tag(g.Key))))
	e := Event{ID: fmt.Sprintf("%x", hash[:10]), TS: end, Group: g, Summary: summary, Paths: ev.Paths, Status: "alert", Reason: "Statistical alert. No reviewer configured."}
	if c.cfg.ModelURL == "" {
		return e, nil
	}
	if err := c.review(&e, routes); err != nil {
		e.Reason = "Model review unavailable"
		e.ModelFailed = true
		return e, nil
	}
	if e.Draft == "" {
		e.Reason = "Insufficient confidence"
		if e.Status == "needs_review" {
			e.Reason = "Uncertain verdict. Inspect the evidence manually."
		}
		return e, nil
	}
	rule, err := policy.Parse(e.Draft, g.Host, m)
	if err != nil {
		e.Reason = "Rule outside the permitted CEL subset"
		e.Draft = ""
		return e, nil
	}
	replay, err := s.Replay(rule, g.Key)
	if err != nil {
		return e, err
	}
	e.Replay = &replay
	if !replay.Passed || !c.ready(p, g.Host, end) {
		e.Reason = "Insufficient baseline or failed replay"
		e.Draft = ""
		return e, nil
	}
	e.Status = "pending"
	e.Expression = rule.Expression
	e.Reason = "Passed historical replay"
	return e, nil
}

func (c *Control) Scan(end int64) error {
	c.scans.Lock()
	defer c.scans.Unlock()
	c.mu.Lock()
	generation := c.generation
	held, err := get(c, "hold", false)
	c.mu.Unlock()
	if err != nil {
		return err
	}
	s, err := c.storage.Open(end, false)
	if err != nil {
		return err
	}
	defer s.Close()
	p, err := s.Profile(c.cfg.Days)
	if err != nil {
		return err
	}
	trends, err := s.Trends()
	if err != nil {
		return err
	}
	groups, err := s.Groups(c.cfg.Min, c.cfg.Scripts)
	if err != nil {
		return err
	}
	benign, err := c.benign(p)
	if err != nil {
		return err
	}
	var selected []logs.Group
	var samples []Sample
	for _, g := range groups {
		if _, ok := benign[g.Key]; ok {
			continue
		}
		selected = append(selected, g)
		if c.cfg.Sampling && g.JA4 != "" && g.ASN != 0 {
			samples = append(samples, Sample{g.Key, end + 300})
		}
		if len(selected) >= c.cfg.Top {
			break
		}
	}
	c.mu.Lock()
	err = c.transact(func(tx *sql.Tx) error {
		if err := put(tx, "profile", p); err != nil {
			return err
		}
		if err := put(tx, "trends", trends); err != nil {
			return err
		}
		if held || c.generation != generation {
			samples = nil
		}
		return put(tx, "samples", samples)
	})
	c.mu.Unlock()
	if err != nil {
		return err
	}
	mapping := policy.NewMapping()
	for _, g := range selected {
		c.mu.Lock()
		stopped := held || c.generation != generation
		c.mu.Unlock()
		if stopped {
			break
		}
		event, err := c.analyze(s, end, p, g, mapping)
		if err != nil {
			return err
		}
		if event.ModelFailed {
			if err := audit(c.db, end, "model_error", event.ID); err != nil {
				return err
			}
		}
		data, err := json.Marshal(event)
		if err != nil {
			return err
		}
		c.mu.Lock()
		if generation != c.generation {
			c.mu.Unlock()
			break
		}
		result, err := c.db.Exec("INSERT OR IGNORE INTO events VALUES(?,?,?,?)", event.ID, end, string(data), event.Status)
		c.mu.Unlock()
		if err != nil {
			return err
		}
		if n, _ := result.RowsAffected(); n == 0 {
			continue
		}
		now := time.Now().Unix()
		mode := c.mode(p, g.Host, now)
		if event.Status == "pending" && mode != "review" {
			event.Status = "observed"
			op := "shadow"
			if mode == "autonomous" {
				op = "challenge"
			}
			if err = c.Action(op, event.ID, now, true); err != nil {
				audit(c.db, now, "skipped", event.ID)
				event.Reason = "Rule was not applied"
			} else {
				event.Reason = "Applied temporary " + op
			}
		}
		if err = c.notify(event); err != nil {
			audit(c.db, now, "webhook_error", event.ID)
		}
	}
	return c.transact(func(tx *sql.Tx) error {
		if _, err := tx.Exec("DELETE FROM events WHERE ts<? AND status!='active'", end-14*logs.Day); err != nil {
			return err
		}
		if _, err := tx.Exec("UPDATE events SET status='stale' WHERE status='pending' AND ts<?", end-2*logs.Window); err != nil {
			return err
		}
		return put(tx, "last_scan", end)
	})
}

func (c *Control) Run(ctx context.Context) {
	// Keep lease renewal independent of slow model calls and long scans.
	run := func(name string, every time.Duration, job func(int64) error) {
		ticker := time.NewTicker(every)
		defer ticker.Stop()
		for ctx.Err() == nil {
			now := time.Now().Unix()
			if err := job(now); err != nil {
				log.Printf("%s: %T", name, err)
				audit(c.db, now, name+"_error", fmt.Sprintf("%T", err))
			}
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
			}
		}
	}
	stopped := make(chan struct{})
	go func() { defer close(stopped); run("monitor", 30*time.Second, c.Maintain) }()
	run("scan", 15*time.Second, func(now int64) error {
		end := now / logs.Window * logs.Window
		last, err := get(c, "last_scan", int64(0))
		if err != nil || last == end {
			return err
		}
		return c.Scan(end)
	})
	<-stopped
}
