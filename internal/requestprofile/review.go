package requestprofile

import (
	"slices"
	"strings"
)

// HeaderReview powers advisory observations. In context mode its novelty
// score can also veto a proposed adjustment, never authorize one by itself.
type HeaderReview struct {
	Agent          FieldModel       `json:"agent"`
	Language       FieldModel       `json:"language"`
	Cutoff         int              `json:"cutoff"`
	CookieContexts map[string]uint8 `json:"cookie_contexts,omitempty"`
}

type FieldModel struct {
	GrammarSupport
	Patterns map[uint64]bool `json:"patterns,omitempty"`
}

func (r *HeaderReview) valid(fit, cal int) bool {
	if r == nil {
		return true
	}
	if r.Cutoff < 5 || r.Cutoff > maxBytes || !validHeaderSignals(r.CookieContexts) {
		return false
	}
	enabled := false
	for _, m := range []*FieldModel{&r.Agent, &r.Language} {
		if m.Fit == 0 && m.Calibration == 0 && m.Patterns == nil {
			continue
		}
		if m.Fit < minSamples || m.Fit > fit || m.Calibration < minSamples || m.Calibration > cal || len(m.Patterns) == 0 || len(m.Patterns) > maxFeatures {
			return false
		}
		for k, v := range m.Patterns {
			if !v || k > mask5 {
				return false
			}
		}
		enabled = true
	}
	return enabled || len(r.CookieContexts) > 0
}

func measureField(m *FieldModel, lines []string, fit bool) (int, bool) {
	left, score := maxBytes, 0
	for _, line := range lines {
		left -= len(line)
		if left < 0 || strings.ContainsAny(line, "\x00\r\n") {
			return 0, false
		}
		if line == "" {
			continue
		}
		score = max(score, inspectPatterns(m.Patterns, line, fit))
		if len(m.Patterns) > maxFeatures {
			return 0, false
		}
	}
	return score, true
}

type reviewFit struct {
	model    HeaderReview
	scores   [][2]int
	disabled [2]bool
	votes    map[string]uint8
	seen     map[string]bool
	full     bool
}

func (r *reviewFit) observe(x Input, h HeaderValues, cal bool) {
	var scores [2]int
	for i, lines := range [][]string{{h.UserAgent}, h.AcceptLanguage} {
		if r.disabled[i] || !slices.ContainsFunc(lines, func(s string) bool { return s != "" }) {
			continue
		}
		m := []*FieldModel{&r.model.Agent, &r.model.Language}[i]
		if m.Patterns == nil {
			m.Patterns = map[uint64]bool{}
		}
		n, ok := measureField(m, lines, !cal)
		if !ok {
			r.disabled[i] = true
			continue
		}
		if cal {
			m.Calibration++
			scores[i] = n
		} else {
			m.Fit++
		}
	}
	if cal {
		r.scores = append(r.scores, scores)
	}
	r.observeCookies(x, h.Cookies, cal)
}

func (r *reviewFit) finish() *HeaderReview {
	if len(r.scores) < minSamples {
		return nil
	}
	s := make([]ShapeScore, len(r.scores))
	for i, m := range []*FieldModel{&r.model.Agent, &r.model.Language} {
		if r.disabled[i] || min(m.Fit, m.Calibration) < minSamples || len(m.Patterns) == 0 {
			*m = FieldModel{}
			continue
		}
		for j, row := range r.scores {
			s[j].Unseen = max(s[j].Unseen, row[i])
		}
	}
	slices.SortFunc(s, compareScores)
	r.model.Cutoff = sortedCutoff(s, 1000).Unseen
	if !r.full {
		for k, count := range r.votes {
			if count != headerSupport {
				delete(r.votes, k)
			}
		}
		r.model.CookieContexts = r.votes
	}
	if len(r.model.CookieContexts) == 0 && r.model.Agent.Fit == 0 && r.model.Language.Fit == 0 {
		return nil
	}
	return &r.model
}

// Novelty returns the strongest field, never the sum of overlapping matches.
func (r *HeaderReview) Novelty(agent, language []string) (field string, score int, ok bool) {
	for i, lines := range [][]string{agent, language} {
		m := []*FieldModel{&r.Agent, &r.Language}[i]
		if m.Fit == 0 {
			continue
		}
		n, complete := measureField(m, lines, false)
		if !complete {
			return "", 0, false
		}
		if n > score {
			field = []string{"user_agent", "accept_language"}[i]
			score = n
		}
	}
	return field, score, true
}

// Separate field roles without saving names, values or request targets.
// A cookie must recur in the same method and path with an equivalent value
// class. Only distinct method/target/form inputs count across both splits.
func cookieContext(x Input, name, value string) string {
	path, _, _ := strings.Cut(x.Target, "?")
	if !strings.HasPrefix(path, "/") || name == "" || len(name) > 128 || len(value) > 2048 || !opaqueToken(value) {
		return ""
	}
	kind := "opaque"
	switch {
	case value == "":
		kind = "empty"
	case strings.Trim(value, "0123456789") == "":
		kind = "number"
	case strings.HasSuffix(value, "="):
		kind = "padded"
	case strings.Contains(value, "."):
		kind = "dotted"
	}
	return digest("cookie-role/v1/" + digest(x.Method) + digest(path) + digest(name) + kind)
}

func (r *reviewFit) observeCookies(x Input, lines []string, cal bool) {
	if r.full || len(lines) != 1 || len(lines[0]) > maxBytes || strings.Count(lines[0], ";") >= maxFields {
		return
	}
	if r.votes == nil {
		r.votes = map[string]uint8{}
		r.seen = map[string]bool{}
	}
	context := digest(digest(x.Method) + digest(x.Target) + digest(x.Form))
	for pair := range strings.SplitSeq(lines[0], ";") {
		name, value, ok := strings.Cut(strings.TrimSpace(pair), "=")
		if !ok {
			continue
		}
		key := cookieContext(x, name, value)
		n := r.votes[key]
		if key == "" || n >= headerSupport || cal && n < support {
			continue
		}
		id := key + context
		if r.seen[id] {
			continue
		}
		if len(r.seen) >= maxFeatures {
			r.full = true
			r.votes = nil
			r.seen = nil
			return
		}
		r.seen[id] = true
		if cal || n < support {
			r.votes[key]++
		}
	}
}

// CookieSupport requires an unambiguous match in the original header.
func (r *HeaderReview) CookieSupport(x Input, lines []string, key string) bool {
	if len(lines) != 1 || len(lines[0]) > maxBytes || len(r.CookieContexts) == 0 || key == "" {
		return false
	}
	found := false
	for pair := range strings.SplitSeq(lines[0], ";") {
		name, value, ok := strings.Cut(strings.TrimSpace(pair), "=")
		if name != key {
			continue
		}
		if found || !ok || r.CookieContexts[cookieContext(x, name, value)] != headerSupport {
			return false
		}
		found = true
	}
	return found
}
