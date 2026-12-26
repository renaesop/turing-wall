package policy

import (
	"slices"
	"strconv"
	"strings"
)

// Predicate is one term in a validated, conjunctive rule. Keep ASN as a
// canonical decimal string so a JSON client need not use floating point.
type Predicate struct {
	Field  string   `json:"field"`
	Op     string   `json:"op"`
	Values []string `json:"values"`
}

func (r Rule) Predicates() []Predicate {
	out := make([]Predicate, 0, len(r.terms))
	for _, t := range r.terms {
		p := Predicate{Field: t.field, Op: t.op}
		for _, v := range t.values {
			switch val := v.(type) {
			case int64:
				p.Values = append(p.Values, strconv.FormatInt(val, 10))
			case string:
				p.Values = append(p.Values, val)
			}
		}
		out = append(out, p)
	}
	return out
}

// MatchAll is used only with the output of Rule.Predicates. Missing fields
// never satisfy a predicate, even for logs with incomplete fingerprints.
func MatchAll(terms []Predicate, attrs map[string]string) bool {
	if len(terms) == 0 {
		return false
	}
	for _, p := range terms {
		v := attrs[p.Field]
		if v == "" || len(p.Values) == 0 {
			return false
		}
		switch p.Op {
		case "in":
			if !slices.Contains(p.Values, v) {
				return false
			}
		case "==":
			if v != p.Values[0] {
				return false
			}
		case "startsWith":
			if !strings.HasPrefix(v, p.Values[0]) {
				return false
			}
		case "contains":
			if !strings.Contains(v, p.Values[0]) {
				return false
			}
		default:
			return false
		}
	}
	return true
}
