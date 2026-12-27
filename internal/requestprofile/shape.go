package requestprofile

import (
	"cmp"
	"errors"
	"iter"
	"net/url"
	"slices"
	"strings"
)

// ErrShapeInput marks an unsupported input. Count it separately in evaluations.
var ErrShapeInput = errors.New("invalid or oversized shape input")

// ShapeDetector is a frozen, in-memory anomaly detector. Never persist
// input headers or pass them to the LLM.
type ShapeDetector struct {
	site     *Profile
	patterns [len(shapeFields)]map[uint64]bool
	cutoff   ShapeScore
}

// Keep each grammar independent. Never use header presence or order.
var shapeFields = [...]string{"path", "name", "value", "cookie_name", "cookie_value"}

// Rotating identifiers commonly use unreserved or Base64 characters.
// Their novelty alone is weak evidence. This does not suppress CRS.
func opaqueToken(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || strings.IndexByte("-._~+/=", c) >= 0 {
			continue
		}
		return false
	}
	return true
}

// ShapeScore orders stable contract violations above any number of
// unfamiliar sequences. Contract violations tie with one another.
type ShapeScore struct {
	Contract bool `json:"contract"`
	Unseen   int  `json:"unseen"`
}

func compareScores(a, b ShapeScore) int {
	if a.Contract != b.Contract {
		if a.Contract {
			return 1
		}
		return -1
	}
	return cmp.Compare(a.Unseen, b.Unseen)
}

// ShapeFinding contains only static reason codes and counts.
type ShapeFinding struct {
	Score  ShapeScore `json:"score"`
	Reason string     `json:"reason,omitempty"`
	Alert  bool       `json:"alert"`
}

func (d *ShapeDetector) Cutoff() ShapeScore { return d.cutoff }

// FitShapes takes two disjoint, approved normal streams for one site.
// The calibration stream sets the cutoff but never adds a pattern.
func FitShapes(fit, calibration iter.Seq2[Input, []string]) (*ShapeDetector, error) {
	return fitShapes(cookieStream(fit), cookieStream(calibration), nil)
}

func fitShapes(fit, calibration iter.Seq2[Input, HeaderValues], gateway *Trainer) (*ShapeDetector, error) {
	d := &ShapeDetector{}
	t := gateway
	if t == nil {
		t = &Trainer{model: New()}
		d.site = t.model
	}
	cookieFit, cookieCal := 0, 0
	for i := range d.patterns {
		d.patterns[i] = make(map[uint64]bool)
	}
	for x, h := range fit {
		cookies := h.Cookies
		if len(cookies) > 0 {
			cookieFit++
		}
		if err := t.observe(x, h, false); err != nil {
			return nil, err
		}
		if _, err := d.measure(x, cookies, true); err != nil {
			return nil, err
		}
	}
	if t.model.Samples < minSamples {
		return nil, errors.New("at least 1000 normal fit requests are required")
	}
	if gateway == nil {
		if _, err := t.Finish(); err != nil {
			return nil, err
		}
	}
	var scores []ShapeScore
	for x, h := range calibration {
		cookies := h.Cookies
		if len(cookies) > 0 {
			cookieCal++
		}
		f, err := d.measure(x, cookies, false)
		if err != nil {
			return nil, err
		}
		scores = append(scores, f.Score)
		// Preserve the original precision fit on all trusted requests.
		// In this mode d.site is nil. Neither route contracts nor the
		// precision trainer can affect the independent syntax scores.
		if gateway != nil {
			if err := gateway.observe(x, h, true); err != nil {
				return nil, err
			}
		}
	}
	if len(scores) < minSamples {
		return nil, errors.New("at least 1000 separate normal calibration requests are required")
	}
	d.cutoff = shapeCutoff(scores)
	if gateway != nil {
		if (cookieFit != 0 || cookieCal != 0) && min(cookieFit, cookieCal) < minSamples {
			return nil, errors.New("cookie calibration needs at least 1000 cookie-bearing samples in each split")
		}
		// Limit incremental blocks to a tighter tail than advisory alerts.
		d.cutoff = sortedCutoff(scores, 1000)
		gateway.model.Shape = &ShapePolicy{Version: 1, CalibrationSamples: len(scores), CookieFit: cookieFit, CookieCalibration: cookieCal, Patterns: d.patterns[:], Cutoff: d.cutoff}
	}
	return d, nil
}

// Split conformal upper quantile for an alert budget of 0.8% (1/125).
// ceil((n+1)*124/125) = n+1-floor((n+1)/125). Use a strict comparison.
func shapeCutoff(scores []ShapeScore) ShapeScore {
	slices.SortFunc(scores, compareScores)
	return sortedCutoff(scores, 125)
}

func sortedCutoff(scores []ShapeScore, denominator int) ShapeScore {
	n := len(scores)
	cutoff := scores[n-(n+1)/denominator]
	// A single changed byte can affect five overlapping five-grams.
	// Require more evidence even when the calibration stream is constant.
	if !cutoff.Contract {
		cutoff.Unseen = max(cutoff.Unseen, 5)
	}
	return cutoff
}

// Inspect reads Cookie values transiently. Pass nil for a consistently
// header-free fit, calibration and evaluation. Never interpret errors as clean.
func (d *ShapeDetector) Inspect(x Input, cookies []string) (ShapeFinding, error) {
	f, err := d.measure(x, cookies, false)
	if err != nil {
		return ShapeFinding{}, err
	}
	f.Alert = compareScores(f.Score, d.cutoff) > 0
	return f, nil
}

func (d *ShapeDetector) measure(x Input, cookies []string, train bool) (ShapeFinding, error) {
	r, ok := parse(x)
	if !ok {
		return ShapeFinding{}, ErrShapeInput
	}
	var f ShapeFinding
	visit := func(i int, value string) {
		n := inspectPatterns(d.patterns[i], value, train)
		if n > f.Score.Unseen {
			f.Score.Unseen = n
			f.Reason = shapeFields[i]
		}
	}
	visit(0, r.path)
	for _, p := range r.fields {
		visit(1, p.name)
		visit(2, p.value)
	}
	remaining := maxBytes
	for _, line := range cookies {
		remaining -= len(line) + 1
		if remaining < 0 {
			return ShapeFinding{}, ErrShapeInput
		}
		// Split before decoding. Never join unrelated cookies or replace
		// literal plus signs. Keep malformed fragments as single fields.
		for pair := range strings.SplitSeq(line, ";") {
			name, value, _ := strings.Cut(strings.Trim(pair, " \t"), "=")
			for i, part := range [2]string{name, value} {
				if decoded, err := url.PathUnescape(part); err == nil {
					part = decoded
				}
				if !opaqueToken(part) {
					visit(3+i, part)
				}
			}
		}
	}
	if train {
		total := 0
		for _, p := range d.patterns {
			total += len(p)
		}
		if total > maxFeatures {
			return ShapeFinding{}, errors.New("too many distinct shape patterns")
		}
	} else if d.site != nil {
		if reason := d.site.Match(x); reason == "parameter_layout" || reason == "field_character_class" {
			f = ShapeFinding{Score: ShapeScore{Contract: true}, Reason: reason}
		}
	}
	return f, nil
}
