package gateway

import (
	"bytes"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	defaults "github.com/corazawaf/coraza-coreruleset/coraza/v3"
	crs "github.com/corazawaf/coraza-coreruleset/crs/v4"
	"github.com/corazawaf/coraza/v3"
	"github.com/jcchavezs/mergefs"
	"github.com/renaesop/turing-wall/internal/requestprofile"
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
		cfg := strings.NewReplacer("{$TW_PROFILE_MODE:shadow}", "shadow", "{$TW_PROFILE_FILE:off}", "off", "{$TW_FORM_CHARSET:utf-8}", profile.charset, "{$TW_ALLOW_PUT:0}", profile.put).Replace(pieces[1])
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
func TestProfileRuleAfterCRS(t *testing.T) {
	raw, err := os.ReadFile("Caddyfile")
	if err != nil {
		t.Fatal(err)
	}
	directives := strings.Split(string(raw), string(rune(96)))[1]
	trained := requestprofile.New()
	for range 1000 {
		if err = trained.Observe(requestprofile.Input{Method: "POST", Target: "/cart", Form: "quantity=22"}); err != nil {
			t.Fatal(err)
		}
	}
	var b bytes.Buffer
	if err = trained.Write(&b); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(t.TempDir(), "sample.profile")
	if err = os.WriteFile(file, b.Bytes(), 0600); err != nil {
		t.Fatal(err)
	}
	load := func(mode, path string) (coraza.WAF, error) {
		config := strings.NewReplacer("{$TW_PROFILE_MODE:shadow}", mode, "{$TW_PROFILE_FILE:off}", path, "{$TW_FORM_CHARSET:utf-8}", "utf-8", "{$TW_ALLOW_PUT:0}", "0").Replace(directives)
		return coraza.NewWAF(coraza.NewWAFConfig().WithRootFS(mergefs.Merge(crs.FS, defaults.FS)).WithDirectives(config))
	}
	for _, mode := range []string{"shadow", "enforce"} {
		waf, err := load(mode, file)
		if err != nil {
			t.Fatal(err)
		}
		for _, tc := range []struct {
			body string
			flag bool
		}{{"quantity=11", false}, {"quantity=two", true}, {"unknown=11", true},
			{"quantity=12&lang=en", false}, {"quantity=two&lang=en", true},
			{"quantity=10&quantity=20", true}, {"quantity=12&new=x&test=y", true}} {
			tx := waf.NewTransaction()
			tx.ProcessConnection("192.0.2.1", 4567, "192.0.2.2", 443)
			tx.ProcessURI("/cart", "POST", "HTTP/1.1")
			tx.AddRequestHeader("Host", "shop.example")
			tx.AddRequestHeader("User-Agent", "GatewayTests")
			tx.AddRequestHeader("Accept", "*/*")
			tx.AddRequestHeader("Content-Type", "application/x-www-form-urlencoded")
			tx.AddRequestHeader("Content-Length", strconv.Itoa(len(tc.body)))
			if tx.ProcessRequestHeaders() != nil {
				t.Fatal("unexpected header interruption")
			}
			if _, _, err := tx.WriteRequestBody([]byte(tc.body)); err != nil {
				t.Fatal(err)
			}
			hit, err := tx.ProcessRequestBody()
			if err != nil {
				t.Fatal(err)
			}
			if tc.flag && mode == "enforce" {
				if hit == nil || hit.RuleID != 10008 || hit.Status != 403 {
					t.Fatal("expected a profile interruption")
				}
			} else if hit != nil {
				t.Fatal("changed a passing request")
			}
			reader, err := tx.RequestBodyReader()
			if err != nil {
				t.Fatal(err)
			}
			var body bytes.Buffer
			if _, err = body.ReadFrom(reader); err != nil || body.String() != tc.body {
				t.Fatal("profile changed the buffered body")
			}
			if err = tx.Close(); err != nil {
				t.Fatal(err)
			}
		}
	}
	if _, err = load("enforce", "off"); err == nil {
		t.Fatal("missing profile accepted")
	}
	if _, err = load("unknown", file); err == nil {
		t.Fatal("unknown mode accepted")
	}
}
