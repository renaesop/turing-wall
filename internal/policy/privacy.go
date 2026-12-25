package policy

import (
	"crypto/sha256"
	_ "embed"
	"fmt"
	"regexp"
	"strings"
)

//go:embed vocab.txt
var vocab string

var (
	words  = map[string]bool{"": true, ":id": true, ":hash": true, ":uuid": true}
	digits = regexp.MustCompile("^[0-9]+$")
	uuid   = regexp.MustCompile("(?i)^[a-f0-9]{8}(-[a-f0-9]{4}){3}-[a-f0-9]{12}$")
	hash   = regexp.MustCompile("(?i)^[a-f0-9]{20,}$")
)

func init() {
	for word := range strings.FieldsSeq(vocab) {
		words[word] = true
	}
}

func Template(path string) string {
	path, _, _ = strings.Cut(path, "?")
	parts := strings.Split(path, "/")
	for i, s := range parts {
		switch {
		case digits.MatchString(s) || strings.Contains(s, "@"):
			parts[i] = ":id"
		case uuid.MatchString(s):
			parts[i] = ":uuid"
		case hash.MatchString(s):
			parts[i] = ":hash"
		}
	}
	return strings.Join(parts, "/")
}

// A mapping is discarded after each ten-minute analysis window.
type Mapping struct {
	forward map[[2]string]string
	reverse map[string][2]string
}

func NewMapping() *Mapping { return &Mapping{make(map[[2]string]string), make(map[string][2]string)} }
func (m *Mapping) Alias(kind, value string) string {
	k := [2]string{kind, value}
	if s, ok := m.forward[k]; ok {
		return s
	}
	name := fmt.Sprintf("%s_%d", kind, len(m.forward)+1)
	if kind == "seg" {
		digest := sha256.Sum256([]byte(value))
		name = fmt.Sprintf("seg_%x", digest[:6])
		if _, exists := m.reverse[name]; exists {
			name = fmt.Sprintf("seg_%x", digest[:])
		}
	}
	m.forward[k] = name
	m.reverse[name] = k
	return name
}

func (m *Mapping) Path(path string) string {
	parts := strings.Split(Template(path), "/")
	for i, s := range parts {
		if !words[s] {
			parts[i] = m.Alias("seg", s)
		}
	}
	return strings.Join(parts, "/")
}

func (m *Mapping) restore(field, value string) (string, error) {
	if m == nil {
		return value, nil
	}
	switch field {
	case "host", "client_ip":
		kind := "host"
		if field == "client_ip" {
			kind = "ip"
		}
		if k := m.reverse[value]; k[0] == kind {
			return k[1], nil
		}
		return "", ErrRule
	case "path", "path_template":
		parts := strings.Split(value, "/")
		for i, s := range parts {
			if strings.HasPrefix(s, "seg_") {
				k := m.reverse[s]
				if k[0] != "seg" {
					return "", ErrRule
				}
				parts[i] = k[1]
			}
		}
		return strings.Join(parts, "/"), nil
	}
	return value, nil
}
