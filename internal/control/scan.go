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
	event, err := c.assess(s, end, p, g, m)
	// Keep this local signal visible even when review is unavailable. It
	// changes the queue label only, never the model score or its authority.
	if err == nil && event.LinkedWriteReview() {
		event.Status = "needs_review"
		event.Reason = fmt.Sprintf("%d successful writes after both a failed read and a parent denial. %s", g.CurrentLinkedWrites, event.Reason)
		if err := c.reviewWrites(s, &event); err != nil {
			return Event{}, err
		}
	}
	return event, err
}

func (e Event) LinkedWriteReview() bool {
	return e.Group.IsFamily() && e.Group.CurrentLinkedWrites > 0
}

func (c *Control) assess(s TrafficWindow, end int64, p logs.Profile, g logs.Group, m *policy.Mapping) (Event, error) {
	ev, err := s.Evidence(g.Key)
	if err != nil {
		return Event{}, err
	}
	summary, routes := summarize(g, ev, p, m)
	hash := sha256.Sum256([]byte(fmt.Sprint(end, tag(g.Key))))
	e := Event{ID: fmt.Sprintf("%x", hash[:10]), TS: end, Group: g, Summary: summary, Paths: ev.Paths, Status: "alert", Reason: "Statistical alert. No reviewer configured."}
	e.Earlier = ev.Earlier
	if g.ShowSequence() {
		e.Sequences = ev.Sequences
	}
	// Treat broad growth as observation-only when every dominant spike
	// tracks its site's growth. Keep concentrated bursts and errors visible.
	if g.Proportional && g.Successful && g.Volume*2 < g.N && !g.Scan && !g.Spread && !g.Mismatch && c.ready(p, g.Host, end) {
		e.Status = "observed"
		e.Reason = fmt.Sprintf("All successful. Route share %.2f%% vs %.2f%% historically during site-wide growth. Observation only.",
			100*float64(g.RouteTotal)/float64(g.SiteTotal), 100*g.Normal/g.SiteNormal)
		return e, nil
	}
	if c.cfg.ModelURL == "" {
		return e, nil
	}
	started := time.Now()
	reviewErr := c.review(&e, routes)
	e.ReviewMS = time.Since(started).Milliseconds()
	if reviewErr != nil {
		e.Reason = "Model review unavailable"
		if e.Assessment != nil {
			e.Status = "needs_review"
			e.Reason = "Split assessments. Independent review unavailable. Inspect manually."
		}
		e.ModelFailed = true
		return e, nil
	}
	if e.Arbitration != nil {
		e.Status = "needs_review"
		e.Reason = "Conflicting assessments. Median of threat, inverse benign and independent review. Manual inspection only."
		return e, nil
	}
	if g.ReviewOnly() {
		e.Status = "needs_review"
		e.Reason = "Correlated or newly partitioned evidence. Manual inspection only."
		return e, nil
	}
	switch e.Band() {
	case "low", "unrated":
		e.Reason = "Insufficient confidence"
		// Preserve a human escalation for concentrated, unprecedented
		// bursts without raising the model score or granting authority.
		if g.Normal == 0 && g.SiteNormal > 0 && float64(g.Volume) > 5*g.SiteNormal && g.Volume*2 >= g.N && c.ready(p, g.Host, end) {
			e.Status = "needs_review"
			e.Reason = fmt.Sprintf("Low confidence. A new route received %d requests vs %.1f expected across the site. Inspect manually.", g.Volume, g.SiteNormal)
		}
		return e, nil
	case "medium":
		e.Status = "needs_review"
		e.Reason = "Uncertain verdict. Inspect the evidence manually."
		return e, nil
	}
	identity := mask(g.JA4, safeFP) != "" || g.ASN > 0
	for _, peer := range ev.Peers {
		identity = identity || mask(peer.JA4H, safeFP) != ""
	}
	if !identity {
		e.Reason = "No fingerprint or ASN to scope a rule"
		return e, nil
	}
	if !c.ready(p, g.Host, end) {
		e.Reason = "Site baseline unavailable"
		return e, nil
	}
	if err := c.draft(&e, routes); err != nil {
		e.ModelFailed = true
		e.Reason = "Rule draft unavailable"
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
	if !replay.Passed || !replay.Qualifies() {
		e.Reason = "Historical replay failed"
		e.Draft = ""
		return e, nil
	}
	e.Status = "pending"
	e.Expression = rule.Expression
	e.Reason = "Passed historical replay"
	if !e.StrongEvidence() {
		e.Reason = "Passed replay. Manual challenge only. A block requires very high confidence and two signals."
	}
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
		if c.cfg.Gateway == NginxLog && event.Status == "pending" {
			event.Status = "needs_review"
			event.Reason = "Log-only observation. No rule was published."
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
		if event.Status == "pending" && mode != "review" && (mode != "autonomous" || event.StrongEvidence()) {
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
		if event.Status == "observed" && event.Replay == nil {
			continue
		}
		if err = c.notify(event); err != nil {
			audit(c.db, now, "webhook_error", event.ID)
		}
	}
	headers, err := c.headerBatch(s, end)
	if err != nil {
		return err
	}
	c.mu.Lock()
	review := !held && generation == c.generation
	c.mu.Unlock()
	if review {
		c.assessHeaders(&headers)
	}
	return c.transact(func(tx *sql.Tx) error {
		if len(headers.Groups) != 0 {
			if err := put(tx, "header_review", headers); err != nil {
				return err
			}
		}
		if _, err := tx.Exec("DELETE FROM events WHERE ts<? AND status!='active'", end-14*logs.Day); err != nil {
			return err
		}
		if _, err := tx.Exec("UPDATE events SET status='stale' WHERE status='pending' AND ts<?", end-logs.ReviewHorizon); err != nil {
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
	width, _ := logs.WindowWidth(c.cfg.WindowSeconds) // validated at construction
	run("scan", 15*time.Second, func(now int64) error {
		end := now / width * width
		last, err := get(c, "last_scan", int64(0))
		if err != nil || last == end {
			return err
		}
		return c.Scan(end)
	})
	<-stopped
}
