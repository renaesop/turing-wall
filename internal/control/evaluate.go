package control

import (
	"encoding/json"
	"errors"

	"github.com/renaesop/turing-wall/internal/logs"
	"github.com/renaesop/turing-wall/internal/policy"
)

// Observation deliberately excludes internal IDs, raw routes, model prose,
// restored expressions and any action that could be submitted for approval.
type Observation struct {
	Evidence   json.RawMessage `json:"evidence"`
	Reason     string          `json:"reason"`
	Baseline   bool            `json:"baseline_ready"`
	Confidence *float64        `json:"confidence,omitempty"`
	Replay     *logs.Replay    `json:"replay,omitempty"`
}

func Evaluate(cfg Config, end int64) ([]Observation, error) {
	if end <= 0 || cfg.LogDir == "" || cfg.Top < 1 || cfg.Top > 20 || cfg.Min < 5 || cfg.Days < 7 || cfg.Days > 28 {
		return nil, errors.New("invalid evaluation window or limits")
	}
	if cfg.ModelURL != "" && cfg.Model == "" {
		return nil, errors.New("select an explicit model for evaluation")
	}
	s, err := logs.Open(cfg.LogDir, end, false)
	if err != nil {
		return nil, err
	}
	defer s.Close()
	p, err := s.Profile(cfg.Days)
	if err != nil {
		return nil, err
	}
	groups, err := s.Groups(cfg.Min, cfg.Scripts)
	if err != nil {
		return nil, err
	}
	stable := map[logs.Key]bool{}
	for _, fp := range p.Frequent {
		stable[fp.Key] = true
	}
	// Never open the state database, start a scheduler, or contact a gateway.
	c := Control{cfg: Config{Days: cfg.Days, ModelURL: cfg.ModelURL, Model: cfg.Model, ModelKey: cfg.ModelKey}}
	mapping := policy.NewMapping()
	out := []Observation{}
	for _, g := range groups {
		if stable[g.Key] {
			continue
		}
		event, err := c.analyze(s, end, p, g, mapping)
		if err != nil {
			return nil, err
		}
		one := Observation{Evidence: json.RawMessage(event.Summary), Reason: event.Reason, Baseline: c.ready(p, g.Host, end), Replay: event.Replay}
		if event.Red != "" && event.Ops != "" {
			one.Confidence = &event.Confidence
		}
		out = append(out, one)
		if len(out) == cfg.Top {
			break
		}
	}
	return out, nil
}
