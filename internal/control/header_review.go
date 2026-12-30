package control

import (
	"encoding/json"
	"time"

	"github.com/renaesop/turing-wall/internal/logs"
)

// HeaderBatch is stored separately from approvable events. The top uncertain
// group may receive two advisory assessments and a blind tie-break.
type HeaderBatch struct {
	End                   int64
	Seconds               int64
	Groups                []logs.HeaderEvidence
	Assessment            *Assessment
	Arbitration           *float64
	Threat, Benign, Judge string
	Failed                bool
	ReviewMS              int64
}

type headerSource interface {
	HeaderGroups() ([]logs.HeaderEvidence, error)
}

func (c *Control) headerBatch(s TrafficWindow, end int64) (HeaderBatch, error) {
	var b HeaderBatch
	src, ok := s.(headerSource)
	if !ok || c.cfg.Gateway == NginxAuth || c.cfg.Gateway == NginxLog {
		return b, nil
	}
	rows, err := src.HeaderGroups()
	if err != nil || len(rows) == 0 {
		return b, err
	}
	b.End = end
	b.Seconds, _ = logs.WindowWidth(c.cfg.WindowSeconds)
	b.Groups = rows
	return b, nil
}

func (c *Control) assessHeaders(b *HeaderBatch) {
	if !c.cfg.HeaderModelReview || c.cfg.ModelURL == "" || len(b.Groups) == 0 {
		return
	}
	g := b.Groups[0]
	if g.Kind != "uncertain" && g.Kind != "conflict" {
		return
	}
	// Use only the validated, deliberately narrow projection from HeaderGroups.
	// Exclude host, raw logs, identifiers, routes and all ground truth.
	payload, _ := json.Marshal(map[string]any{
		"window_seconds": b.Seconds, "field": g.Field, "category": g.Kind, "normal_support": g.Support,
		"rule": g.Rule, "peak_crs_score": g.Risk, "requests": g.N, "responses_403": g.Denied,
		"structural_alerts": g.Novel, "prior_ten_minutes": g.Prior,
	})
	e := Event{Summary: string(payload)}
	started := time.Now()
	err := c.reviewWithTasks(&e, "[]", "HeaderVerdict",
		"Estimate the probability that malicious traffic dominates this group. State the strongest evidence and uncertainty.",
		"Estimate the probability that benign traffic dominates this group. Consider routine clients and signature collisions.",
		"Independently estimate the probability of malicious traffic dominating this group. Discuss the strongest alternative.")
	b.ReviewMS = time.Since(started).Milliseconds()
	if err != nil {
		b.Failed = true
		return
	}
	b.Assessment, b.Arbitration = e.Assessment, e.Arbitration
	b.Threat, b.Benign, b.Judge = e.Red, e.Ops, e.ArbiterReason
}
