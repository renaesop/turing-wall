package requestprofile

import (
	"fmt"
	"net/url"
	"strings"

	"github.com/corazawaf/coraza/v3/types"
	"github.com/corazawaf/coraza/v3/types/variables"
)

// A collision is specific to a pinned CRS rule, a field role and a captured
// fragment. Its use also requires evidence for the current HTTP method.
type Collision struct {
	Rule  int
	Field string
}

type collisionFit struct {
	counts   map[string]uint8
	methods  map[string]string
	paths    map[string]bool
	disabled bool
}

func (f *collisionFit) vote(key, method, target string, cal bool) {
	if key == "" || f.disabled {
		return
	}
	raw, _, _ := strings.Cut(target, "?")
	path, err := url.PathUnescape(raw)
	if err != nil || !strings.HasPrefix(raw, "/") || strings.ContainsAny(target, " \r\n") {
		return
	}
	if f.counts == nil {
		f.counts = map[string]uint8{}
		f.methods = map[string]string{}
		f.paths = map[string]bool{}
	}
	if cal && f.counts[key] < support {
		return
	}
	id := digest(key + digest(path))
	if !f.paths[id] {
		if len(f.paths) >= maxFeatures {
			f.disabled = true
			return
		}
		f.paths[id] = true
		if !cal && f.counts[key] < support || cal && f.counts[key] < headerSupport {
			f.counts[key]++
		}
	}
	if cal {
		return
	}
	mk := digest(key + digest(method))
	if _, ok := f.methods[mk]; !ok && len(f.methods) >= maxFeatures {
		f.disabled = true
		return
	}
	f.methods[mk] = key
	// A shared match on a different method cannot create a local vote.
	id = digest(mk + digest(path))
	if f.counts[mk] < 2 && !f.paths[id] {
		if len(f.paths) >= maxFeatures {
			f.disabled = true
			return
		}
		f.paths[id] = true
		f.counts[mk]++
	}
}

func (f *collisionFit) finish() map[string]uint8 {
	if f.disabled {
		return nil
	}
	out := map[string]uint8{}
	for mk, k := range f.methods {
		if f.counts[k] == headerSupport && f.counts[mk] >= 2 {
			out[mk] = headerSupport
		}
	}
	return out
}

func collisionKey(m types.MatchedRule) (string, Collision) {
	id := m.Rule().ID()
	ds := m.MatchedDatas()
	if m.Rule().Version() != ruleset || m.Rule().Severity() != types.RuleSeverityCritical || len(ds) == 0 {
		return "", Collision{}
	}
	d := ds[0]
	var field string
	switch d.Variable() {
	case variables.RequestBasename:
		if id != 920440 || len(ds) > 2 || (len(ds) == 2 && ds[1].Variable() != variables.TX) {
			return "", Collision{}
		}
		field = "extension"
	case variables.RequestFilename:
		if id != 930130 {
			return "", Collision{}
		}
		field = "path"
	case variables.RequestHeaders:
		if id != 913100 || !strings.EqualFold(d.Key(), "User-Agent") {
			return "", Collision{}
		}
		field = "user_agent"
	case variables.RequestCookies, variables.RequestCookiesNames:
		if id != 930120 && id != 932260 && id != 932250 || d.Key() == "" {
			return "", Collision{}
		}
		field = "cookie_value"
		if d.Variable() == variables.RequestCookiesNames {
			field = "cookie_name"
		}
	case variables.Args, variables.ArgsNames:
		if id != 930120 && id != 932260 || d.Key() == "" {
			return "", Collision{}
		}
		field = "argument_value"
		if d.Variable() == variables.ArgsNames {
			field = "argument_name"
		}
	default:
		return "", Collision{}
	}
	token := m.Data()
	if id != 920440 {
		if len(ds) != 1 {
			return "", Collision{}
		}
		val, ok := strings.CutPrefix(token, "Matched Data: ")
		if !ok || strings.Count(val, " found within ") != 1 {
			return "", Collision{}
		}
		token, _, _ = strings.Cut(val, " found within ")
	}
	if len(token) == 0 || len(token) > 128 {
		return "", Collision{}
	}
	// For a command-pattern match, require an entire cookie value. A
	// substring, a name, or a change of case cannot inherit this evidence.
	if id == 932250 {
		if field != "cookie_value" || d.Value() != token {
			return "", Collision{}
		}
	} else {
		token = strings.ToLower(token)
	}
	return digest(fmt.Sprintf("collision/v1/%d/%s/%s", id, field, digest(token))), Collision{id, field}
}

func (f *collisionFit) observe(matches []types.MatchedRule, x Input, cal bool) {
	for _, m := range matches {
		k, _ := collisionKey(m)
		if k != "" {
			f.vote(k, x.Method, x.Target, cal)
		}
	}
}

// A known fragment needs corroboration by the transaction's shape. Refuse
// ambiguous matches and structured operators even when the capture recurs.
func boundedCapture(m types.MatchedRule, c Collision) bool {
	v := m.MatchedDatas()[0].Value()
	if len(v) == 0 || len(v) > 2048 || strings.ContainsAny(v, "\r\n\x00\\|") || strings.Contains(v, "..") {
		return false
	}
	if c.Rule == 932250 {
		// collisionKey has bound the complete literal on both streams.
		return !strings.ContainsAny(v, " \t\x60;()&/")
	}
	if strings.ContainsAny(v, "<>") {
		// One unpaired delimiter is legal in a cookie octet string.
		// Do not generalize this to markup, path syntax or other fields.
		if c.Field != "cookie_value" || c.Rule != 930120 || strings.Count(v, "<")+strings.Count(v, ">") != 1 || strings.ContainsAny(v, " \t/;=\"") {
			return false
		}
	}
	if c.Rule == 920440 {
		return true
	}
	token, _, _ := strings.Cut(strings.TrimPrefix(m.Data(), "Matched Data: "), " found within ")
	v, token = strings.ToLower(v), strings.ToLower(token)
	if len(v) <= len(token) || strings.Count(v, token) != 1 {
		return false
	}
	if c.Rule == 913100 {
		return strings.Contains(v, "/") && strings.Contains(v, " ")
	}
	if c.Rule == 932260 && strings.ContainsAny(v, ";&$\x60()") {
		return false
	}
	if c.Rule == 930120 || c.Rule == 930130 {
		i := strings.Index(v, token)
		if (i == 0 || v[i-1] == '/') && (i+len(token) == len(v) || v[i+len(token)] == '/') {
			return false
		}
	}
	return true
}

// ConfirmedCollisions admits at most one supported match, optionally paired
// with an independently supported file extension policy. Any unrecognized
// scored rule vetoes the entire adjustment.
func (s *ShapePolicy) ConfirmedCollisions(matches []types.MatchedRule, method string, score int) (Collision, bool) {
	if s == nil || len(s.Collisions) == 0 || score != 5 && score != 10 {
		return Collision{}, false
	}
	var hit Collision
	ext := false
	for _, m := range matches {
		sev := m.Rule().Severity()
		if sev == types.RuleSeverityUnset || sev >= types.RuleSeverityInfo {
			continue
		}
		k, c := collisionKey(m)
		if k == "" || s.Collisions[digest(k+digest(method))] != headerSupport || !boundedCapture(m, c) {
			return Collision{}, false
		}
		if strings.HasPrefix(c.Field, "cookie_") && s.CookieFit == 0 {
			return Collision{}, false
		}
		if c.Rule == 920440 {
			if ext {
				return Collision{}, false
			}
			ext = true
		} else {
			if hit.Rule != 0 {
				return Collision{}, false
			}
			hit = c
		}
	}
	if hit.Rule == 0 || ext != (score == 10) {
		return Collision{}, false
	}
	return hit, ext
}
