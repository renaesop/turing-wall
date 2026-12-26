package control

import (
	"github.com/renaesop/turing-wall/internal/logs"
	"github.com/renaesop/turing-wall/internal/policy"
)

// TrafficWindow keeps all steps of a review on the same immutable snapshot.
type TrafficWindow interface {
	Close()
	Profile(days int) (logs.Profile, error)
	Trends() ([]logs.Trend, error)
	Groups(minimum int, scripts []string) ([]logs.Group, error)
	Evidence(logs.Key) (logs.Evidence, error)
	WriteSequence(logs.Key) (*logs.WriteSequence, error)
	Replay(policy.Rule, logs.Key) (logs.Replay, error)
	Health() (map[string]logs.Hit, map[string]bool, error)
}

// The reference adapters use a local DuckDB snapshot and Caddy's leased
// replacement API. An adapter error must never count as an acknowledgement.
type Storage interface {
	Open(end int64, recent bool) (TrafficWindow, error)
}
type GatewayAdapter interface {
	Replace(now int64, rules []Rule, samples []Sample) error
}

type DuckDB struct {
	Dir           string
	WindowSeconds int64
}

func (s DuckDB) Open(end int64, recent bool) (TrafficWindow, error) {
	return logs.OpenWindow(s.Dir, end, recent, s.WindowSeconds)
}

type Caddy struct{ Admin string }

func (g Caddy) Replace(now int64, rules []Rule, samples []Sample) error {
	return Push(g.Admin, rules, now, samples)
}
