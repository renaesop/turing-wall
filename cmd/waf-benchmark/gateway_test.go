package main

import (
	"bytes"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
	"github.com/renaesop/turing-wall/internal/requestprofile"
	"net/http"
	"testing"
)

func TestGatewayConnector(t *testing.T) {
	t.Chdir("../..")
	simple := record{method: "GET", target: "/items?count=2", proto: "HTTP/1.1", headers: http.Header{"Cookie": {"id=opaque123"}}, label: "Valid"}
	normal := make([]record, 2000)
	for i := range normal {
		normal[i] = simple
	}
	p, err := requestprofile.FitGatewayShapes(shapeInputs([][]record{normal[:1000]}, true), shapeInputs([][]record{normal[1000:]}, true))
	if err != nil {
		t.Fatal(err)
	}
	var b bytes.Buffer
	if err = p.Write(&b); err != nil || bytes.Contains(b.Bytes(), []byte("opaque123")) {
		t.Fatal("unexpected profile contents", err)
	}
	changed := simple
	changed.headers = http.Header{"Cookie": {"id=blue:team:green:team:purple:team"}}
	layout := simple
	layout.target = "/items?count=blue"
	invalid := simple
	invalid.target = "/bad%zz"
	space := simple
	space.target = "/two words"
	for _, mode := range []string{"shape", "shadow", "precision"} {
		var h caddyhttp.MiddlewareHandler
		var stop func()
		waf, err := buildConfigured(p, "utf-8", "0", mode, func(c string) error {
			var e error
			h, stop, e = loadHandler(c)
			return e
		})
		if err != nil {
			t.Fatal(err)
		}
		defer stop()
		if rule, err := inspect(waf, invalid, true); err != nil || rule != 200009 {
			t.Fatal("lost URI safety", rule, err)
		}
		if mode == "shape" {
			g := newGatewayResult(len(normal))
			otherLabel := space
			otherLabel.label = "Anomaly"
			err := g.scoreGateway([]record{simple, invalid, space, space, otherLabel}, waf, h, map[requestprofile.Input]bool{})
			if err != nil {
				t.Fatal(err)
			}
			raw, client := g.Caddy["Valid"], g.Client["Valid"]
			if raw.Total != 4 || raw.Rejected != 3 || raw.Inspected != 1 || client.Total != 4 || client.Inspected != 4 ||
				g.RejectedByCause["space"]["Valid"].Total != 2 || g.RejectedByCause["bad_path_escape"]["Valid"].Total != 1 {
				t.Fatalf("client retry changed primary accounting: %+v %+v", raw, client)
			}
			if g.Caddy["all_anomalies"].Rejected != 1 || g.Client["all_anomalies"].Inspected != 1 ||
				g.RejectedByCause["space"]["all_anomalies"].Blocked*2 != g.RejectedByCause["space"]["Valid"].Blocked {
				t.Fatal("replay depended on label or lost an anomaly")
			}
		}
		for i, x := range []record{simple, changed, layout, invalid, space} {
			d, err := throughHandler(h, x, true)
			if err != nil {
				t.Fatal(i, err)
			}
			want := 0
			if i == 1 && mode == "shape" {
				want = 10010
			}
			if i == 2 && mode != "shadow" {
				want = 10008
			}
			if d.rejected != (i >= 3) || d.rule != want {
				t.Errorf("%s sample %d, decision %+v", mode, i, d)
			}
		}
	}
}

func TestOfflineClientRetry(t *testing.T) {
	for _, tc := range []struct{ original, want, cause string }{
		{"/two words?q=a+b&q=%2f&x=%20", "/two%20words?q=a+b&q=%2f&x=%20", "space"},
		{"/items?q=a b&x=1", "/items?q=a%20b&x=1", "space"},
		{"/50%/a%2F%25", "/50%25/a%2F%25", "bad_path_escape"},
		{"/a%z b?q=1", "/a%25z%20b?q=1", "space_and_bad_path_escape"},
		{"/already%20valid", "/already%20valid", "other"},
		{"relative path", "relative path", "other"},
		{"/a\nb c", "/a\nb c", "other"},
		{"/a\rb c", "/a\rb c", "other"},
	} {
		r := record{method: "POST", target: tc.original, proto: "HTTP/1.1", body: "a=red+blue", label: "held-out"}
		copy, cause := r.clientRetry()
		if cause != tc.cause || copy.target != tc.want || r.target != tc.original || copy.body != r.body ||
			copy.method != r.method || copy.proto != r.proto || copy.label != r.label {
			t.Fatal(tc)
		}
		if again, _ := copy.clientRetry(); again.target != copy.target {
			t.Fatal("double encoding", tc)
		}
		if cause != "other" && (r.admitted() || !copy.admitted()) {
			t.Fatal("unexpected HTTP admission", tc)
		}
	}
}

func TestGatewayDenominators(t *testing.T) {
	tr := gatewayTrack{}
	tr.add("Valid", decision{rejected: true})
	if tr["Valid"].BlockedFraction != nil || tr["Valid"].FailureFraction != 1 || tr["Valid"].ParserFraction != 1 || tr["Valid"].DetectionFraction != 0 {
		t.Fatal("rejected sample disappeared")
	}
	tr.add("Valid", decision{rule: 10008})
	tr.add("Valid", decision{})
	c := tr["Valid"]
	if c.Total != 3 || c.Rejected != 1 || c.Inspected != 2 || c.Blocked != 1 || c.Passed != 1 || *c.BlockedFraction != .5 || c.ParserFraction != 1.0/3 || c.DetectionFraction != 1.0/3 || c.FailureFraction != 2.0/3 {
		t.Fatal(c)
	}
}
