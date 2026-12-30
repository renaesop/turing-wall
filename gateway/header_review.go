package gateway

import (
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/caddyserver/caddy/v2"
	"github.com/corazawaf/coraza/v3/experimental/plugins/plugintypes"
	"github.com/corazawaf/coraza/v3/types"
	"github.com/corazawaf/coraza/v3/types/variables"
	"github.com/renaesop/turing-wall/internal/requestprofile"
)

// HeaderObservation is advisory. No code on the enforcement path consumes it.
type HeaderObservation struct {
	Kind       string `json:"kind"`
	Field      string `json:"field"`
	Rule       int    `json:"rule"`
	Risk       int    `json:"risk"`
	Support    string `json:"support"`
	NovelField string `json:"novel_field,omitempty"`
	Unseen     int    `json:"unseen"`
	Cutoff     int    `json:"cutoff"`
}

// The pinned Caddy connector generates an ID for each transaction and shares
// it with the request replacer. Do not configure a client-selected ID header.
// Entries are one-shot, bounded, and contain no raw transaction data.
type pendingObservation struct {
	observation HeaderObservation
	at          time.Time
}

var observations = struct {
	sync.Mutex
	lastSweep time.Time
	byID      map[string]pendingObservation
}{byID: make(map[string]pendingObservation)}

func rememberObservation(id string, report HeaderObservation) {
	if len(id) != 16 {
		return
	}
	now := time.Now()
	observations.Lock()
	defer observations.Unlock()
	if len(observations.byID) >= 8192 {
		if now.Sub(observations.lastSweep) < time.Second {
			return
		}
		observations.lastSweep = now
		for k, p := range observations.byID {
			if now.Sub(p.at) > time.Minute {
				delete(observations.byID, k)
			}
		}
		if len(observations.byID) >= 8192 {
			return
		}
	}
	observations.byID[id] = pendingObservation{report, now}
}

// TakeHeaderObservation joins an advisory result to the final response once.
func TakeHeaderObservation(r *http.Request) HeaderObservation {
	repl, ok := r.Context().Value(caddy.ReplacerCtxKey).(*caddy.Replacer)
	if !ok {
		return HeaderObservation{}
	}
	v, _ := repl.Get("http.transaction_id")
	id, _ := v.(string)
	observations.Lock()
	p := observations.byID[id]
	delete(observations.byID, id)
	observations.Unlock()
	if time.Since(p.at) > time.Minute {
		return HeaderObservation{}
	}
	return p.observation
}

// Collect independent evidence without replaying a request or changing CRS.
func (r *profileRule) observeHeaders(tx plugintypes.TransactionState, x requestprofile.Input, f requestprofile.ShapeFinding, reason string) {
	v := tx.Variables()
	h := v.RequestHeaders()
	s := r.model.Shape
	model := s.Review
	field, n, ok := model.Novelty(h.Get("User-Agent"), h.Get("Accept-Language"))
	if !ok {
		return
	}
	grammar, _, err := s.Negotiation(h.Get("Accept-Encoding"), h.Get("Accept-Language"))
	if err != nil {
		return
	}
	extra := n > model.Cutoff
	strong := f.Alert || grammar != "" || reason != "" && reason != requestprofile.AddedParameter
	o := HeaderObservation{Unseen: n, Cutoff: model.Cutoff, Support: "none"}
	if extra {
		o.NovelField = field
	}
	if a := v.TX().Get("inbound_anomaly_score_pl1"); len(a) == 1 {
		o.Risk, _ = strconv.Atoi(a[0])
	}
	if history, ok := tx.(interface{ MatchedRules() []types.MatchedRule }); ok {
		matches := history.MatchedRules()
		var firstKey string
		multiple := false
		for _, m := range matches {
			sev := m.Rule().Severity()
			if sev == types.RuleSeverityUnset || sev >= types.RuleSeverityInfo {
				continue
			}
			for _, d := range m.MatchedDatas() {
				var scope string
				switch {
				case d.Variable() == variables.RequestCookies:
					scope = "cookie_value"
				case d.Variable() == variables.RequestCookiesNames:
					scope = "cookie_name"
				case d.Variable() == variables.RequestHeaders && strings.EqualFold(d.Key(), "User-Agent"):
					scope = "user_agent"
				default:
					strong = true
					continue
				}
				// Several signatures or fragments in one field are not independent.
				// Never attach a known cookie's support to a different cookie.
				if o.Field != "" {
					if scope != o.Field || d.Key() != firstKey {
						multiple = true
					}
					continue
				}
				firstKey = d.Key()
				o.Field = scope
				o.Rule = m.Rule().ID()
				if scope != "user_agent" && model.CookieSupport(x, h.Get("Cookie"), d.Key()) {
					o.Support = "same_route"
				}
			}
		}
		if multiple {
			strong = true
			o.Support = "none"
		}
		if id, _ := s.HeaderEvidence(matches, x.Method); id != 0 && o.Support == "none" {
			o.Support = "recurring_capture"
		}
	}
	if o.Field == "" && !extra {
		return
	}
	switch {
	case strong && o.Support != "none":
		o.Kind = "conflict"
	case strong:
		o.Kind = "corroborated"
	case extra && o.Support != "none":
		o.Kind = "conflict"
	case extra:
		o.Kind = "novel"
	case o.Support != "none":
		o.Kind = "familiar"
	default:
		o.Kind = "uncertain"
	}
	if o.Field == "" {
		o.Field = field
	}
	rememberObservation(tx.ID(), o)
}
