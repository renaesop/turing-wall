package gateway

import (
	"os"
	"strconv"
	"strings"
	"testing"

	defaults "github.com/corazawaf/coraza-coreruleset/coraza/v3"
	crs "github.com/corazawaf/coraza-coreruleset/crs/v4"
	"github.com/corazawaf/coraza/v3"
	"github.com/jcchavezs/mergefs"
)

// Exercise the gateway's actual directives in memory. Check individual
// matches, as a single warning may be below the interruption threshold.
func TestSitePolicy(t *testing.T) {
	raw, err := os.ReadFile("Caddyfile")
	if err != nil {
		t.Fatal(err)
	}
	pieces := strings.Split(string(raw), string(rune(96)))
	if len(pieces) != 3 {
		t.Fatal("missing Coraza directives")
	}
	const form = "application/x-www-form-urlencoded"
	for _, profile := range []struct{ charset, put string }{
		{"utf-8", "0"}, {"iso-8859-1", "0"}, {"utf-8", "1"}, {"unknown", "unknown"},
	} {
		cfg := strings.NewReplacer("{$TW_FORM_CHARSET:utf-8}", profile.charset, "{$TW_ALLOW_PUT:0}", profile.put).Replace(pieces[1])
		waf, err := coraza.NewWAF(coraza.NewWAFConfig().WithRootFS(mergefs.Merge(crs.FS, defaults.FS)).WithDirectives(cfg))
		if err != nil {
			t.Fatal(err)
		}
		strict := profile.charset != "iso-8859-1"
		for _, c := range []struct {
			method, uri, media, body string
			id                       int
			want                     bool
		}{
			{"GET", "/?name=Jos%C3%A9", "", "", 920250, false},
			{"GET", "/?name=Jos%E9", "", "", 920250, strict},
			{"GET", "/?caf%E9=value&x=1", "", "", 920250, true},
			{"GET", "/?name=Jos%E9&other=%01", "", "", 920250, true},
			{"POST", "/", form, "name=Jos%E9", 920250, strict},
			{"POST", "/", form + "; charset=UTF-8", "name=Jos%E9", 920250, true},
			{"PUT", "/", form, "name=Jos%E9", 920250, true},
			{"PUT", "/", form, "x=1", 911100, profile.put != "1"},
			{"DELETE", "/", "", "", 911100, true},
		} {
			tx := waf.NewTransaction()
			tx.ProcessConnection("192.0.2.1", 4567, "192.0.2.2", 443)
			tx.ProcessURI(c.uri, c.method, "HTTP/1.1")
			tx.AddRequestHeader("Host", "shop.example")
			tx.AddRequestHeader("User-Agent", "GatewayTests")
			tx.AddRequestHeader("Accept", "*/*")
			if c.media != "" {
				tx.AddRequestHeader("Content-Type", c.media)
				tx.AddRequestHeader("Content-Length", strconv.Itoa(len(c.body)))
			}
			tx.ProcessRequestHeaders()
			if c.body != "" {
				if _, _, err := tx.WriteRequestBody([]byte(c.body)); err != nil {
					t.Fatal(err)
				}
			}
			if _, err := tx.ProcessRequestBody(); err != nil {
				t.Fatal(err)
			}
			matched := false
			for _, m := range tx.MatchedRules() {
				if m.Rule().ID() == c.id {
					matched = true
				}
			}
			if err := tx.Close(); err != nil {
				t.Fatal(err)
			}
			if matched != c.want {
				t.Errorf("profile %+v check %+v matched %v", profile, c, matched)
			}
		}
	}
}
