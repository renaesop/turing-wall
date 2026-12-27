package requestprofile

import (
	"regexp"
	"strings"
)

// RFC 9110 sections 12.4.2, 12.5.3 and 12.5.4 and RFC 4647 section 2.1.
// Accept extension codings. Neither vocabulary nor client identity is learned.
var (
	codingToken   = regexp.MustCompile("^[!#$%&'*+.^_~a-zA-Z0-9|\x60-]+$")
	languageRange = regexp.MustCompile(`^(?:\*|[A-Za-z]{1,8}(?:-[A-Za-z0-9]{1,8})*)$`)
	qualityValue  = regexp.MustCompile(`^[qQ]=(?:0(?:\.[0-9]{0,3})?|1(?:\.0{0,3})?)$`)
)

// GrammarSupport counts distinct trusted requests, never raw header values.
type GrammarSupport struct {
	Fit         int `json:"fit"`
	Calibration int `json:"calibration"`
}

func (g GrammarSupport) valid(fit, cal int) bool {
	return g == (GrammarSupport{}) || g.Fit >= minSamples && g.Calibration >= minSamples && g.Fit <= fit && g.Calibration <= cal && g.Fit <= maxFeatures-g.Calibration
}

type grammarFit struct {
	counts   GrammarSupport
	seen     map[string]bool
	disabled bool
}

// Ignore empty list members. Absence and an entirely empty list provide
// neither a violation nor evidence to enable a contract.
func checkList(lines []string, token *regexp.Regexp) (present, valid bool, err error) {
	remaining := maxBytes
	for _, line := range lines {
		remaining -= len(line) + 1
		if remaining < 0 || strings.ContainsAny(line, "\r\n\x00") {
			return false, false, ErrShapeInput
		}
	}
	for _, line := range lines {
		for item := range strings.SplitSeq(line, ",") {
			item = strings.Trim(item, " \t")
			if item == "" {
				continue
			}
			present = true
			name, q, has := strings.Cut(item, ";")
			if !token.MatchString(strings.TrimRight(name, " \t")) || has && !qualityValue.MatchString(strings.TrimLeft(q, " \t")) {
				return true, false, nil
			}
		}
	}
	return present, true, nil
}

func (g *grammarFit) observe(key string, lines []string, token *regexp.Regexp, cal bool) error {
	present, ok, err := checkList(lines, token)
	if err != nil {
		return err
	}
	if g.disabled || !present {
		return nil
	}
	// One trusted exception in either split vetoes the whole field, even
	// when the same request target previously supplied a valid observation.
	if !ok || !g.seen[key] && len(g.seen) >= maxFeatures {
		g.disabled = true
		g.seen = nil
		return nil
	}
	if g.seen[key] {
		return nil
	}
	if g.seen == nil {
		g.seen = map[string]bool{}
	}
	g.seen[key] = true
	if cal {
		g.counts.Calibration++
	} else {
		g.counts.Fit++
	}
	return nil
}

func (g *grammarFit) confirmed() GrammarSupport {
	if g.disabled || min(g.counts.Fit, g.counts.Calibration) < minSamples {
		return GrammarSupport{}
	}
	return g.counts
}

// Negotiation checks only grammars confirmed independently by this site.
// Unsupported input must not grant an existing score adjustment.
func (s *ShapePolicy) Negotiation(encodings, languages []string) (string, GrammarSupport, error) {
	if s.Encoding.Fit != 0 {
		_, valid, err := checkList(encodings, codingToken)
		if err != nil {
			return "", GrammarSupport{}, err
		}
		if !valid {
			return "accept_encoding", s.Encoding, nil
		}
	}
	if s.Language.Fit != 0 {
		_, valid, err := checkList(languages, languageRange)
		if err != nil {
			return "", GrammarSupport{}, err
		}
		if !valid {
			return "accept_language", s.Language, nil
		}
	}
	return "", GrammarSupport{}, nil
}
