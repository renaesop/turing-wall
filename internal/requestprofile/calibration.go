package requestprofile

import (
	"encoding/hex"
	"fmt"
	"strings"

	"github.com/corazawaf/coraza/v3/types"
	"github.com/corazawaf/coraza/v3/types/variables"
)

// Calibration is an opt-in, frozen extension of a positive security profile.
// It contains byte classes and digests only. Its format depends on the
// particular CRS capture conventions and must be retrained after an upgrade.
type Calibration struct {
	Ruleset  string           `json:"ruleset"`
	Patterns map[uint64]bool  `json:"patterns"`
	Signals  map[string]uint8 `json:"signals"`
}

const (
	CalibrationVersion = 3
	ruleset            = "OWASP_CRS/4.31.0"
	support            = 5
	mask5              = 1<<45 - 1
)

func (p *Profile) validCalibration() bool {
	c := p.Calibration
	if c == nil {
		return p.Version == 1
	}
	if (p.Version != 2 && p.Version != CalibrationVersion) || c.Ruleset != ruleset || c.Patterns == nil || len(c.Patterns) > maxFeatures || c.Signals == nil || len(c.Signals) > maxFeatures {
		return false
	}
	for id, n := range c.Signals {
		if _, err := hex.DecodeString(id); err != nil || len(id) != 32 || n != support {
			return false
		}
	}
	for k, set := range c.Patterns {
		if k > mask5 || !set {
			return false
		}
	}
	return true
}

// Five adjacent classes disambiguate values whose individual trigrams
// are common but whose longer sequences are absent from trusted traffic.
func (c *Calibration) inspect(v string, train bool) int {
	return inspectPatterns(c.Patterns, v, train)
}

func inspectPatterns(patterns map[uint64]bool, v string, train bool) int {
	const boundary = 256
	window := uint64(boundary)
	unseen := 0
	for i := 0; i <= len(v); i++ {
		b := uint64(boundary)
		if i < len(v) {
			b = uint64(class(v[i]))
		}
		window = (window<<9 | b) & mask5
		if i < 3 {
			continue
		}
		if train {
			patterns[window] = true
		} else if !patterns[window] {
			unseen++
		}
	}
	return unseen
}

// Fingerprint only pinned CRS captures on request paths or form/query
// arguments. Never learn headers, protocol failures, or whole rule IDs.
func signal(m types.MatchedRule, x Input) string {
	id := m.Rule().ID()
	data := m.MatchedDatas()
	if len(data) == 0 || m.Rule().Version() != ruleset {
		return ""
	}
	scope := data[0].Variable()
	token := m.Data()
	switch id {
	case 920440:
		if scope != variables.RequestBasename {
			return ""
		}
	case 930130, 930120, 932260:
		if len(data) != 1 {
			return ""
		}
		if id == 930130 {
			if scope != variables.RequestFilename {
				return ""
			}
		} else if scope != variables.Args && scope != variables.ArgsNames {
			return ""
		}
		value, ok := strings.CutPrefix(token, "Matched Data: ")
		if !ok || strings.Count(value, " found within ") != 1 {
			return ""
		}
		token, _, _ = strings.Cut(value, " found within ")
	default:
		return ""
	}
	if token == "" || len(token) > 128 {
		return ""
	}
	if (scope == variables.Args || scope == variables.ArgsNames) && data[0].Key() == "" {
		return ""
	}
	// A reusable site signal needs independent training contexts (see
	// Trainer). Never transfer an exception across request methods.
	return digest(fmt.Sprintf("v3/%s/%d/%d/%s", digest(x.Method), id, scope, strings.ToLower(token)))
}

// Familiar returns the one rule responsible for a five-point score.
// A second scored finding, missing capture or unrecognized rule keeps
// standard CRS enforcement. Administrative rules have no critical severity.
func (c *Calibration) Familiar(matches []types.MatchedRule, x Input) int {
	known := 0
	for _, m := range matches {
		if m.Rule().Severity() != types.RuleSeverityCritical {
			continue
		}
		if known != 0 || c.Signals[signal(m, x)] != support {
			return 0
		}
		known = m.Rule().ID()
	}
	return known
}
