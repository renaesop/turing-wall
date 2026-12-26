package requestprofile

import (
	"bytes"
	"strings"
	"testing"
)

func profileFor(t *testing.T, x Input) *Profile {
	t.Helper()
	p := New()
	for range minSamples {
		if err := p.Observe(x); err != nil {
			t.Fatal(err)
		}
	}
	var b bytes.Buffer
	if err := p.Write(&b); err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{"customer", "order", "Alice", "alpha", "phrase", "87012345"} {
		if strings.Contains(b.String(), secret) {
			t.Fatal("raw metadata persisted")
		}
	}
	frozen, err := Read(&b)
	if err != nil {
		t.Fatal(err)
	}
	return frozen
}

func TestFieldAndLayout(t *testing.T) {
	p := profileFor(t, Input{"POST", "/customer?order=87012345&order=34", "alpha=Alice&phrase=hello"})
	for _, tc := range []struct {
		input Input
		want  string
	}{
		{Input{"POST", "/customer?order=99&order=12", "phrase=hello&alpha=Snow"}, ""},
		{Input{"POST", "/customer?order=19&order=12", "alpha=Snow&phrase=world"}, ""},
		{Input{"POST", "/customer?order=99&order=ab", "alpha=Snow&phrase=hello"}, "field_character_class"},
		{Input{"POST", "/customer?order=99&order=%61b", "alpha=Snow&phrase=hello"}, "field_character_class"},
		{Input{"POST", "/customer?order=99", "alpha=Snow&phrase=hello"}, "parameter_layout"},
		{Input{"POST", "/customer?order=99", "order=12&alpha=Snow&phrase=hello"}, "parameter_layout"},
		{Input{"POST", "/different?order=99", "alpha=Snow"}, ""},
		{Input{"POST", "/different?order=99", "alpha=Green%2BBlue%2BRed%2BWhite"}, "unusual_syntax"},
	} {
		if got := p.Match(tc.input); got != tc.want {
			t.Errorf("got %q want %q", got, tc.want)
		}
	}
	// Scoring is read-only. Repetition cannot teach the profile new values.
	for range 10 {
		if got := p.Match(Input{"POST", "/customer", ""}); got != "parameter_layout" {
			t.Fatal(got)
		}
	}
}
func TestSparseAndVariableRoutes(t *testing.T) {
	p := New()
	for i := range minSamples {
		name := "alpha"
		if i < minRoute-1 {
			name = "beta"
		}
		if err := p.Observe(Input{"GET", "/" + name + "?" + strings.Repeat("a", i%10+1) + "=5", ""}); err != nil {
			t.Fatal(err)
		}
	}
	if err := p.Finish(); err != nil || len(p.Routes) != 0 {
		t.Fatalf("unreliable field model %v", err)
	}
	if got := p.Match(Input{"GET", "/beta?extra=6", ""}); got != "" {
		t.Fatal("overfit sparse route")
	}
}
func TestBoundaries(t *testing.T) {
	p := New()
	if p.Finish() == nil {
		t.Fatal("accepted empty model")
	}
	for _, x := range []Input{{"GET", "https://invalid.example", ""}, {"POST", "/", strings.Repeat("a", maxBytes)}, {"GET", "/?" + strings.Repeat("a&", maxFields+1), ""}} {
		if p.Observe(x) == nil || p.Match(x) != "" {
			t.Fatal("limits not applied")
		}
	}
	for _, src := range []string{"{}", `{"version":1,"samples":1000}`, `{"untrusted":1}`, "null"} {
		if _, err := Read(strings.NewReader(src)); err == nil {
			t.Fatal("missing or invalid profile accepted")
		}
	}
}
func TestRareClassCounts(t *testing.T) {
	g := grams{}
	for range 2 {
		g.inspect("abc", true)
	}
	if g.inspect("XYZ", false) != 3 {
		t.Fatal("expected three rare class windows")
	}
	g.inspect("xyz", true)
	if g.inspect("ABC", false) != 0 {
		t.Fatal("common class windows were flagged")
	}
}
func TestCalibrationFeatures(t *testing.T) {
	c := Calibration{Ruleset: ruleset, Patterns: map[uint64]bool{}, Signals: map[string]uint8{}}
	c.inspect("ABC-123", true)
	if c.inspect("xyz-999", false) != 0 || c.inspect("xy/9", false) != 2 {
		t.Fatal("unexpected class boundaries")
	}
	p := New()
	p.Version = 2
	p.Calibration = &c
	if !p.validCalibration() {
		t.Fatal("valid profile rejected")
	}
	c.Signals["malformed"] = 1
	if p.validCalibration() {
		t.Fatal("untrusted key accepted")
	}
	delete(c.Signals, "malformed")
	c.Ruleset = "unknown"
	if p.validCalibration() {
		t.Fatal("other ruleset accepted")
	}
	if _, valid := p.Assess(Input{"GET", "/", ""}); !valid {
		t.Fatal("valid request skipped")
	}
	if _, valid := p.Assess(Input{"GET", "", ""}); valid {
		t.Fatal("unsupported input eligible for calibration")
	}
}

// Field values can contain unfamiliar combinations of familiar triples.
// Never combine unrelated deviations spread across many fields.
func TestNovelSequencesStayWithinOneField(t *testing.T) {
	p := New()
	p.Version = 2
	p.Calibration = &Calibration{Ruleset: ruleset, Patterns: map[uint64]bool{}, Signals: map[string]uint8{}}
	for range minSamples {
		if err := p.Observe(Input{"GET", "/catalog?first=abc&second=abc", ""}); err != nil {
			t.Fatal(err)
		}
	}
	if err := p.Finish(); err != nil {
		t.Fatal(err)
	}
	// Three letters expose all letter trigrams. Longer fields have five-class
	// sequences that were never present in the short training values.
	for _, tc := range []struct{ target, want string }{
		{"/catalog?first=abcdefgh&second=abcdefgh", ""},
		{"/catalog?first=abcdefghi&second=abc", ""},
		{"/catalog?first=abcdefghij&second=abc", "unseen_value_sequences"},
	} {
		if got := p.Match(Input{"GET", tc.target, ""}); got != tc.want {
			t.Errorf("got %q want %q", got, tc.want)
		}
	}
}

func TestOneNewNameIsAdvisoryOnly(t *testing.T) {
	p := profileFor(t, Input{"POST", "/checkout?id=123", "note=hello"})
	for _, tc := range []struct{ target, form, want string }{
		{"/checkout?lang=en&id=345", "note=hello", AddedParameter},
		{"/checkout?id=345", "note=hello&color=red", AddedParameter},
		{"/checkout?id=abc&color=red", "note=hello", "field_character_class"},
		{"/checkout?id=345&lang=A%2BB%2BC%2BD%2BE", "note=hello", "unusual_syntax"},
		{"/checkout?id=345&note=hi", "note=hello", "parameter_layout"},
		{"/checkout?id=345&id=678", "note=hello", "parameter_layout"},
		{"/checkout?id=345", "renamed=hello", "parameter_layout"},
		{"/checkout?id=345", "note=hello&color=red&lang=en", "parameter_layout"},
		{"/checkout?id=345", "note=hello&color=red&color=red", "parameter_layout"},
	} {
		if got := p.Match(Input{"POST", tc.target, tc.form}); got != tc.want {
			t.Errorf("%+v got %q", tc, got)
		}
	}
}

func TestCalibrationRequiresIndependentContexts(t *testing.T) {
	var onePath, oneField, diverse, files contexts
	for i := range support * 2 {
		name := string(rune('a' + i))
		if onePath.observe("/same", name) != 1 || oneField.observe("/"+name, "same") != 1 {
			t.Fatal("repeated context counted")
		}
		if diverse.observe("/"+name, name) != min(i+1, support) || files.observe("/"+name, "") != min(i+1, support) {
			t.Fatal("unexpected support")
		}
	}
}

func TestUnrelatedFieldsDoNotAccumulateRareSyntax(t *testing.T) {
	p := profileFor(t, Input{"GET", "/site?a=abc&b=abc&c=abc", ""})
	// A sparse route still gets the site-wide syntax check. Each of three
	// unrelated values has a small deviation, none strong on its own.
	for _, v := range []struct{ target, want string }{
		{"/other?a=abc-abc&b=abc-abc&c=abc-abc", ""},
		{"/other?a=abc-abc-abc&b=abc&c=abc", "unusual_syntax"},
	} {
		if got := p.Match(Input{"GET", v.target, ""}); got != v.want {
			t.Errorf("got %q want %q", got, v.want)
		}
	}
}
