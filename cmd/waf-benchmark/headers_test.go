package main

import (
	"bytes"
	"fmt"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
	"github.com/renaesop/turing-wall/internal/requestprofile"
	"net/http"
	"testing"
)

func TestHeaderReview(t *testing.T) {
	t.Chdir("../..")
	const ua = "AppSpider/1.0 (Review)"
	const cookie = "tag=prefixweb.configsuffix"
	normal := func(i int) record {
		r := record{method: "GET", target: fmt.Sprintf("/catalog/p%d", i), proto: "HTTP/1.1", headers: http.Header{"User-Agent": {"OfflineClient/1.0"}, "Cookie": {"tag=simple"}}}
		if i%2 == 0 {
			r.headers.Set("User-Agent", ua)
		} else {
			r.headers.Set("Cookie", cookie)
		}
		return r
	}
	rows := make([]record, 2000)
	for i := range rows {
		rows[i] = normal(i)
		rows[i].headers.Set("Accept-Encoding", "br, zstd;q=0.9")
		rows[i].headers.Set("Accept-Language", "en-GB")
		if i == len(rows)-1 {
			rows[i].headers.Set("Accept-Language", "en_US")
		}
	}
	p, err := requestprofile.FitGatewayProfile(headerInputs(rows[:1000]), headerInputs(rows[1000:]), true)
	if err != nil {
		t.Fatal(err)
	}
	if p.Shape.Encoding.Fit != 1000 || p.Shape.Encoding.Calibration != 1000 || p.Shape.Language.Fit != 0 {
		t.Fatalf("wrong confirmed grammars: %+v %+v", p.Shape.Encoding, p.Shape.Language)
	}
	if len(p.Shape.HeaderSignals) != 2 {
		t.Fatalf("learned %d header signals", len(p.Shape.HeaderSignals))
	}
	var b bytes.Buffer
	if err = p.Write(&b); err != nil || bytes.Contains(b.Bytes(), []byte("AppSpider")) || bytes.Contains(b.Bytes(), []byte("web.config")) {
		t.Fatal("raw header escaped the training boundary", err)
	}
	for _, mode := range []string{"shape", "shadow", "precision"} {
		var h caddyhttp.MiddlewareHandler
		var stop func()
		_, err = buildConfigured(p, "utf-8", "0", mode, func(conf string) error { var e error; h, stop, e = loadHandler(conf); return e })
		if err != nil {
			t.Fatal(err)
		}
		defer stop()
		// An independent exception in the language field leaves its syntax
		// unconstrained. A coding violation vetoes even a known UA credit.
		for _, tc := range []struct {
			agent, encoding string
			expected        int
		}{
			{"Client/1.0", "x-future;q=0.125", 0},
			{"Client/1.0", "gzip;q=1.01", 10010},
			{ua, "gzip;q=1.01", 949110},
		} {
			r := normal(301)
			r.headers.Set("Cookie", "tag=simple")
			r.headers.Set("User-Agent", tc.agent)
			r.headers.Set("Accept-Language", "en_US")
			r.headers.Set("Accept-Encoding", tc.encoding)
			d, e := throughRequest(h, r.readWithHeaders(true, true))
			want := tc.expected
			if want == 10010 && mode != "shape" {
				want = 0
			}
			if e != nil || d.rejected || d.rule != want {
				t.Errorf("mode=%s grammar: got %+v want %d err=%v", mode, d, want, e)
			}
		}
		// This previously unseen client syntax is advisory. The actual
		// request should reach the terminal in all three modes.
		unusual := normal(301)
		unusual.headers.Set("Cookie", "tag=simple")
		unusual.headers.Set("Accept-Language", "en-GB, de-AT;q=0.8, es;q=0.5")
		result, e := throughRequest(h, unusual.readWithHeaders(true, true))
		if e != nil || result.rule != 0 || result.rejected {
			t.Fatalf("unexpected shadow enforcement: %+v %v", result, e)
		}
		if (result.review.NovelField == "accept_language") != (mode != "precision") {
			t.Errorf("missing or unexpected shadow measurement in %s: %+v", mode, result.review)
		}
		// A header must not erase unfamiliar path evidence or an ambiguous
		// duplicate field, even if its capture would qualify in isolation.
		for i := range 3 {
			r := normal(3001)
			if i == 1 {
				r = normal(301)
				r.headers.Add("Cookie", "extra=plain")
			}
			if i == 2 {
				r = normal(300)
				r.headers.Add("User-Agent", "Other/1.0")
			}
			d, e := throughRequest(h, r.readWithHeaders(true, true))
			if e != nil || d.rejected || d.rule == 0 {
				t.Errorf("mode=%s ambiguous or unfamiliar sample=%d outcome=%+v err=%v", mode, i, d, e)
			}
		}
		for i, tc := range []struct {
			agent, session string
			accepted       bool
		}{
			{ua, "tag=simple", true},
			{"OfflineClient/1.0", cookie, true},
			{ua, cookie, false},
			{"AppSpider/1.0", "tag=simple", false},
			{"OfflineClient/1.0", "tag=web.config", false},
			{"OfflineClient/1.0", "tag=prefix/web.config", false},
		} {
			r := normal(301)
			r.headers.Set("User-Agent", tc.agent)
			r.headers.Set("Cookie", tc.session)
			d, e := throughRequest(h, r.readWithHeaders(true, true))
			if e != nil || d.rejected || (d.rule == 0) != (mode == "shape" && tc.accepted) {
				t.Errorf("mode=%s sample=%d outcome=%+v err=%v", mode, i, d, e)
			}
		}
	}

	// Remove the legacy dictionary to isolate the context decision. Reload
	// the same frozen profile through the real connector in both modes.
	p.Shape.HeaderSignals = nil
	if len(p.Shape.Collisions) != 2 {
		t.Fatalf("learned %d context keys", len(p.Shape.Collisions))
	}
	for _, mode := range []string{"shape", "context"} {
		var h caddyhttp.MiddlewareHandler
		var stop func()
		_, err = buildConfigured(p, "utf-8", "0", mode, func(conf string) error {
			var e error
			h, stop, e = loadHandler(conf)
			return e
		})
		if err != nil {
			t.Fatal(err)
		}
		defer stop()
		for _, tc := range []struct {
			name     string
			index    int
			change   func(http.Header)
			eligible bool
		}{
			{"known agent", 300, nil, true},
			{"embedded cookie", 301, nil, true},
			{"duplicate cookie", 301, func(h http.Header) { h.Add("Cookie", "another=one") }, false},
			{"two signals", 300, func(h http.Header) { h.Set("Cookie", cookie) }, false},
			{"different structure", 301, func(h http.Header) { h.Set("Cookie", "tag=web.config") }, false},
			{"invalid negotiation", 300, func(h http.Header) { h.Set("Accept-Encoding", "gzip;q=1.01") }, false},
			{"novel language", 301, func(h http.Header) { h.Set("Accept-Language", "en-GB, de-AT;q=0.8, es;q=0.5") }, false},
		} {
			r := normal(tc.index)
			if tc.change != nil {
				tc.change(r.headers)
			}
			d, e := throughRequest(h, r.readWithHeaders(true, true))
			if e != nil || d.rejected || (d.rule == 0) != (mode == "context" && tc.eligible) {
				t.Errorf("%s %s got %+v err=%v", mode, tc.name, d, e)
			}
		}
	}
	p.Shape.Review = nil
	if _, err = buildConfigured(p, "utf-8", "0", "context", nil); err == nil {
		t.Fatal("context accepted a missing header review model")
	}
}

func TestRestoredHeadersAreBounded(t *testing.T) {
	r := record{method: "GET", target: "/keep?order=1&order=2", proto: "HTTP/1.1", headers: http.Header{"Host": {"forbidden.invalid"}, "Authorization": {"must-not-replay"}, "User-Agent": {"Client/1.0"}, "Cookie": {"test=1"}}}
	q := r.readWithHeaders(true, true)
	if q == nil {
		t.Fatal("unexpected rejection")
	}
	defer q.Body.Close()
	if q.Host != "benchmark.invalid" || q.RequestURI != r.target || q.Header.Get("Authorization") != "" || q.Header.Get("Cookie") != "test=1" || q.UserAgent() != "Client/1.0" {
		t.Fatal("unexpected replay fields")
	}
	r.headers.Set("User-Agent", "invalid\nheader")
	if r.readWithHeaders(true, true) != nil {
		t.Fatal("accepted malformed header")
	}
}
