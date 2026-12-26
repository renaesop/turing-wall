package bouncer

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/renaesop/turing-wall/internal/policy"
)

func fixture(t *testing.T, now int64) Snapshot {
	t.Helper()
	expr := `asn in [64512,64513] && path_template.startsWith("/orders/") && path.contains("/view") && method == "GET"`
	p, err := policy.Parse(expr, "store.test", nil)
	if err != nil {
		t.Fatal(err)
	}
	return Snapshot{Until: now + 90, Rules: []Rule{{ID: "test", Host: "store.test", Action: "block", Expression: p.Expression, Expires: now + 7200, All: p.Predicates()}}}
}

func publish(t *testing.T, s *Server, v Snapshot) int {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	resp := httptest.NewRecorder()
	s.Admin(resp, httptest.NewRequest("PUT", "/rules", bytes.NewReader(b)))
	return resp.Code
}

func check(s *Server, host, asn, path string) *httptest.ResponseRecorder {
	req := httptest.NewRequest("GET", "/check", nil)
	req.Header.Set("X-TW-Host", host)
	req.Header.Set("X-TW-ASN", asn)
	req.Header.Set("X-TW-Path", path)
	req.Header.Set("X-TW-Method", "GET")
	w := httptest.NewRecorder()
	s.Check(w, req)
	return w
}

func TestScopedLease(t *testing.T) {
	s := new(Server)
	now := time.Now().Unix()
	const path = "/orders/192/view"
	hit := func() int { return check(s, "store.test", "64512", path).Code }
	if hit() != 204 {
		t.Fatal("cold start")
	}
	v := fixture(t, now)
	shadow := v.Rules[0]
	shadow.ID = "test-shadow"
	shadow.Action = "shadow"
	v.Rules = append([]Rule{shadow}, v.Rules...)
	if publish(t, s, v) != 200 || hit() != 403 {
		t.Fatal("block must precede shadow")
	}
	for _, r := range []*httptest.ResponseRecorder{
		check(s, "other.test", "64512", path), check(s, "store.test", "", path),
		check(s, "store.test", "64514", path), check(s, "store.test", "64512", "/orders/7?x=/view"),
		check(s, "store.test", "64512", "/other/view"),
	} {
		if r.Code != 204 || r.Header().Get("X-TW-Rule") != "" {
			t.Fatal("out of scope match")
		}
	}
	// Advance past each deadline independently without sleeps.
	expired := fixture(t, now)
	expired.Until = now - 1
	s.current.Store(&expired)
	if hit() != 204 {
		t.Fatal("stale lease")
	}
	other := fixture(t, now)
	other.Rules[0].Expires = now - 1
	s.current.Store(&other)
	if hit() != 204 {
		t.Fatal("expired rule")
	}
}

func TestAtomicReplace(t *testing.T) {
	now := time.Now().Unix()
	s := new(Server)
	if publish(t, s, fixture(t, now)) != 200 {
		t.Fatal("publish")
	}
	for name, edit := range map[string]func(*Snapshot){
		"long lease":         func(v *Snapshot) { v.Until = now + 7200 },
		"stale":              func(v *Snapshot) { v.Until = now - 1 },
		"expired":            func(v *Snapshot) { v.Rules[0].Expires = now - 1 },
		"duplicate":          func(v *Snapshot) { v.Rules = append(v.Rules, v.Rules[0]) },
		"unknown action":     func(v *Snapshot) { v.Rules[0].Action = "challenge" },
		"predicate mismatch": func(v *Snapshot) { v.Rules[0].All = v.Rules[0].All[:1] },
		"wrong scope":        func(v *Snapshot) { v.Rules[0].Host = "other.test" },
		"invalid syntax":     func(v *Snapshot) { v.Rules[0].Expression = "true" },
	} {
		v := fixture(t, now)
		edit(&v)
		if publish(t, s, v) != 400 || check(s, "store.test", "64513", "/orders/42/view").Code != 403 {
			t.Fatal(name)
		}
	}
	out := httptest.NewRecorder()
	s.Check(out, httptest.NewRequest(http.MethodPut, "/rules", nil))
	if out.Code != 404 {
		t.Fatal("admin accessible from check socket")
	}
}
