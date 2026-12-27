package requestprofile

import (
	"strconv"
	"strings"
	"testing"
)

func TestNegotiationGrammar(t *testing.T) {
	for _, tc := range []struct {
		value           string
		language, valid bool
	}{
		{"gzip, br; q=1.,\t*, ,new-token;Q=0.123", false, true},
		{"a+b, x.ext, foo; q=0.", false, true},
		{"zstd; q=1.001", false, false},
		{"gzip;q=.3", false, false},
		{"a;q=0.1234", false, false},
		{"a; q=0.5; q=0.2", false, false},
		{"a b", false, false},
		{"en-Latn-US,zh-Hans;q=1.000,*;q=0", true, true},
		{"en-001", true, true},
		{"abcdefghi", true, false},
		{"en_US", true, false},
		{"en-*", true, false},
		{"en--GB", true, false},
	} {
		token := codingToken
		if tc.language {
			token = languageRange
		}
		present, valid, err := checkList([]string{"", tc.value}, token)
		if !present || valid != tc.valid || err != nil {
			t.Errorf("wrong syntax result for %q: %v %v %v", tc.value, present, valid, err)
		}
	}
	for _, lines := range [][]string{nil, {"", " , \t, "}} {
		if present, ok, err := checkList(lines, codingToken); present || !ok || err != nil {
			t.Fatal("empty list contributed evidence")
		}
	}
	for _, v := range []string{"x\r\ny", strings.Repeat("x", maxBytes)} {
		if _, _, err := checkList([]string{v}, codingToken); err != ErrShapeInput {
			t.Fatal("unsupported field accepted")
		}
	}
	if _, ok, _ := checkList([]string{"br", "gzip;q=2"}, codingToken); ok {
		t.Fatal("ignored a second field line")
	}
}

func TestNegotiationConfirmation(t *testing.T) {
	var g grammarFit
	for i := 0; i < 2*minSamples; i++ {
		key := strconv.Itoa(i)
		if err := g.observe(key, []string{"br"}, codingToken, i >= minSamples); err != nil {
			t.Fatal(err)
		}
		if err := g.observe(key, []string{"gzip"}, codingToken, true); err != nil {
			t.Fatal(err)
		}
		if i < 2*minSamples-1 && g.confirmed() != (GrammarSupport{}) {
			t.Fatal("duplicate or overlap counted")
		}
	}
	support := g.confirmed()
	if support.Fit != minSamples || support.Calibration != minSamples {
		t.Fatal("missing support")
	}
	p := ShapePolicy{Language: support}
	if reason, s, err := p.Negotiation(nil, []string{"en_US"}); reason != "accept_language" || s != support || err != nil {
		t.Fatal("language failure not reported")
	}
	if reason, _, err := p.Negotiation([]string{"invalid coding"}, nil); reason != "" || err != nil {
		t.Fatal("untrained field enforced")
	}
	if err := g.observe("1", []string{"not a token"}, codingToken, true); err != nil || g.confirmed() != (GrammarSupport{}) {
		t.Fatal("counterexample did not disable grammar")
	}
	for _, v := range []GrammarSupport{{minSamples, 0}, {-1, minSamples}, {minSamples, minSamples + 1}, {0, 1}} {
		if v.valid(minSamples, minSamples) {
			t.Fatal("accepted invalid support")
		}
	}
}
