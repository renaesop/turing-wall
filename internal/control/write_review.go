package control

import (
	"encoding/json"
	"fmt"
	"time"

	"github.com/renaesop/turing-wall/internal/logs"
	"github.com/renaesop/turing-wall/internal/policy"
)

// WriteReview is an independent analyst signal. It has no rule, action,
// expression or replay. Its confidence must never replace the group score.
type WriteReview struct {
	Evidence    json.RawMessage `json:"evidence"`
	Writes      int             `json:"linked_writes"`
	Assessment  *Assessment     `json:"assessment,omitempty"`
	Arbitration *float64        `json:"arbitration,omitempty"`
	Confidence  *float64        `json:"confidence,omitempty"`
	Band        string          `json:"band"`
	ReviewMS    int64           `json:"review_ms,omitempty"`
	ModelFailed bool            `json:"model_failed,omitempty"`
}

func writeSummary(g logs.Group, earlier *logs.FamilyHistory, seq *logs.WriteSequence) (string, error) {
	data := map[string]any{
		"host": policy.NewMapping().Alias("host", g.Host), "ja4": "", "asn": g.ASN, "window_seconds": g.WindowSeconds, "n": seq.Current.Requests,
		"scope":             "one exact path, no client identity, successful write methods do not prove changes",
		"same_path_current": seq.Current, "same_path_previous_10_min": seq.Prior,
		"peak_current_2xx_writes_per_sec":                             seq.Peak,
		"response_times_seconds_from_window_start":                    seq.Times,
		"failed_reads_on_path":                                        seq.Current.ReadErrors + seq.Prior.ReadErrors,
		"current_2xx_writes_after_both_parent_denial_and_failed_read": seq.Linked,
		"prior_2xx_writes_after_both":                                 seq.PriorLinked,
		"family_last_10_minutes_including_path": map[string]int64{
			"requests": g.PriorN, "errors": g.Prior4xx + g.Prior5xx, "writes": g.PriorWrites,
		},
	}
	if earlier != nil {
		data["family_60_to_10_minutes_ago"] = map[string]int{
			"requests": earlier.Requests, "errors": earlier.Failures, "successes": earlier.Successes,
			"writes": earlier.Writes, "routes": earlier.Routes, "routes_with_errors": earlier.FailedRoutes,
		}
	}
	b, err := json.Marshal(data)
	return string(b), err
}

func (c *Control) reviewWrites(s TrafficWindow, event *Event) error {
	g := event.Group
	seq, err := s.WriteSequence(g.Key)
	if err != nil || seq == nil {
		return err
	}
	// Never attach one path's score to a larger set of template matches.
	if int64(seq.Linked) != g.CurrentLinkedWrites {
		return nil
	}
	summary, err := writeSummary(g, event.Earlier, seq)
	if err != nil {
		return err
	}
	v := &WriteReview{Evidence: json.RawMessage(summary), Writes: seq.Linked, Band: "unrated"}
	event.WriteReview = v
	if c.cfg.ModelURL == "" {
		return nil
	}
	// Separate context and blind adjudication. No family opinions or
	// draft authority are passed into this second read.
	e := Event{Group: logs.Group{Key: g.Key}, Summary: summary}
	start := time.Now()
	err = c.review(&e, "[]")
	v.ReviewMS = time.Since(start).Milliseconds()
	event.ReviewMS += v.ReviewMS
	v.Assessment, v.Arbitration = e.Assessment, e.Arbitration
	event.WriteThreat, event.WriteOps, event.WriteJudge = e.Red, e.Ops, e.ArbiterReason
	if err != nil {
		v.ModelFailed = true
		event.Reason += " Separate path review unavailable."
		return nil
	}
	v.Confidence, v.Band = &e.Confidence, e.Band()
	event.Reason += fmt.Sprintf(" Separate path review %s (%.2f).", v.Band, e.Confidence)
	return nil
}
