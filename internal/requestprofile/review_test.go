package requestprofile

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

func TestShadowNormalCookieSupport(t *testing.T) {
	var fit reviewFit
	x := Input{Method: "GET", Target: "/cart"}
	raw := []string{"cart_token=private123"}
	// Exact duplicates, including split overlap, never confirm a field.
	for i := 0; i < minSamples; i++ {
		fit.observe(x, HeaderValues{Cookies: raw, UserAgent: "Sample/2.3"}, false)
	}
	for i := 0; i < minSamples; i++ {
		fit.observe(x, HeaderValues{Cookies: raw, UserAgent: "Sample/4.5"}, true)
	}
	if fit.finish().CookieSupport(x, raw, "cart_token") {
		t.Fatal("duplicate support")
	}
	fit = reviewFit{}
	for i := 0; i < 2*minSamples; i++ {
		row := x
		row.Target += fmt.Sprintf("?page=%d", i)
		fit.observe(row, HeaderValues{Cookies: raw, UserAgent: "Sample/2.3", AcceptLanguage: []string{"es-ES,en;q=0.1"}}, i >= minSamples)
	}
	m := fit.finish()
	if !m.valid(minSamples, minSamples) || !m.CookieSupport(x, []string{"cart_token=rotated123"}, "cart_token") {
		t.Fatal("missing same-site normal evidence")
	}
	for _, q := range []Input{{Method: "POST", Target: x.Target}, {Method: x.Method, Target: "/checkout"}} {
		if m.CookieSupport(q, raw, "cart_token") {
			t.Fatal("cross-context support")
		}
	}
	for _, lines := range [][]string{{"cart_token=123"}, {"cart_token=A; cart_token=B"}, {"cart_token=x", "cart_token=y"}, {"other=rotated123"}} {
		if m.CookieSupport(x, lines, "cart_token") {
			t.Fatal("ambiguous context")
		}
	}
	data, _ := json.Marshal(m)
	for _, s := range []string{"cart_token", "private123", "/cart", "Sample", "es-ES"} {
		if bytes.Contains(data, []byte(s)) {
			t.Fatal("profile retained raw values")
		}
	}
	if _, n, ok := m.Novelty([]string{"Sample/9.2"}, []string{"fr-FR,de;q=0.5"}); !ok || n != 0 {
		t.Fatal("known structure flagged")
	}
	if field, n, ok := m.Novelty(nil, []string{"new (shape) / variant"}); !ok || field != "accept_language" || n <= m.Cutoff {
		t.Fatal("unseen structure not recorded")
	}
	if _, _, ok := m.Novelty([]string{strings.Repeat("x", maxBytes+1)}, nil); ok {
		t.Fatal("unbounded field measured")
	}
	m.Agent.Calibration = 1
	if m.valid(minSamples, minSamples) {
		t.Fatal("insufficient support accepted")
	}
}

func TestShadowUsesMaximumAndSeparateCalibration(t *testing.T) {
	var f reviewFit
	for i := range 2 * minSamples {
		h := HeaderValues{UserAgent: "A/1.0", AcceptLanguage: []string{"en-GB"}}
		if i == minSamples {
			h.UserAgent = "other (shape) / client + extension"
		}
		f.observe(Input{}, h, i >= minSamples)
	}
	p := f.finish()
	value := "other (shape) / client + extension"
	_, u, _ := p.Novelty([]string{value}, nil)
	_, l, _ := p.Novelty(nil, []string{value})
	_, both, _ := p.Novelty([]string{value}, []string{value})
	if u == 0 || l == 0 || u != p.Cutoff || both != max(u, l) {
		t.Fatal("calibration modified fit or weak findings accumulated")
	}
}
