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

func TestGatewayDenominators(t *testing.T) {
	tr := gatewayTrack{}
	tr.add("Valid", decision{rejected: true})
	if tr["Valid"].BlockedFraction != nil || tr["Valid"].FailureFraction != 1 {
		t.Fatal("rejected sample disappeared")
	}
	tr.add("Valid", decision{rule: 10008})
	tr.add("Valid", decision{})
	c := tr["Valid"]
	if c.Total != 3 || c.Rejected != 1 || c.Inspected != 2 || c.Blocked != 1 || c.Passed != 1 || *c.BlockedFraction != .5 || c.FailureFraction != 2.0/3 {
		t.Fatal(c)
	}
}
