package gateway

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
)

const good = `host == "example.test" && ja4 == "fp" && asn in [12, 15] && path.startsWith("/api/")`

func TestRules(t *testing.T) {
	for _, expr := range []string{`client_ip == "127.0.0.1"`, good + ` || true`, good + ` && path.matches(".*")`, `host == "x" && asn == 1`, good + ` && asn == 0`} {
		s := snapshot{Until: 190, Rules: []rule{{ID: "r", Action: "block", Expression: expr, Expires: 200}}}
		if s.compile(100) == nil {
			t.Fatalf("unsafe expression %s", expr)
		}
	}
	s := snapshot{Until: 190, Rules: []rule{{ID: "r", Action: "challenge", Expression: good, Expires: 180}}}
	if err := s.compile(100); err != nil {
		t.Fatal(err)
	}
	attrs := map[string]any{"ja4": "fp", "host": "example.test", "asn": int64(12), "path": "/api/v1"}
	if _, a := s.match(101, attrs); a != "challenge" {
		t.Fatal(a)
	}
	if _, a := s.match(180, attrs); a != "" {
		t.Fatal("TTL")
	}
	s.Rules[0].Expires = 1000
	if _, a := s.match(190, attrs); a != "" {
		t.Fatal("expired lease")
	}
}

func TestHandler(t *testing.T) {
	defer applied.Store(nil)
	now := time.Now().Unix()
	var e = edge{queue: make(chan map[string]any, 1)}
	for _, a := range []string{"shadow", "block", "challenge"} {
		s := snapshot{Until: now + 60, Rules: []rule{{ID: "example", Action: a, Expression: `host=="example.test" && ja4=="fp" && path.contains("api")`, Expires: now + 30}}}
		if err := s.compile(now); err != nil {
			t.Fatal(err)
		}
		applied.Store(&s)
		request := httptest.NewRequest("POST", "https://example.test/api/42?key=hidden", strings.NewReader(`{"password":"hidden","op":1}`))
		request.Header.Set("Content-Type", "application/json")
		request = request.WithContext(withHello(request, "fp"))
		w := httptest.NewRecorder()
		err := e.ServeHTTP(w, request, caddyhttp.HandlerFunc(func(w http.ResponseWriter, r *http.Request) error {
			var obj map[string]any
			if json.NewDecoder(r.Body).Decode(&obj) != nil || obj["password"] != "hidden" {
				t.Fatal("lost request body")
			}
			w.WriteHeader(201)
			return nil
		}))
		if err != nil || w.Code != map[string]int{"shadow": 201, "block": 403, "challenge": 429}[a] {
			t.Fatal(w.Code, err)
		}
		row := <-e.queue
		b, _ := json.Marshal(row)
		if strings.Contains(string(b), "hidden") || row["path_template"] != "/api/:id" || row["action"] != a {
			t.Fatal(string(b))
		}
	}
}

func withHello(r *http.Request, fp string) context.Context {
	return context.WithValue(r.Context(), helloKey{}, &fp)
}

func TestProof(t *testing.T) {
	seed := "100." + sign("100", "bound") + "."
	for i := 0; i < 200000; i++ {
		token := fmt.Sprint(seed, i)
		if verified(token, "bound", 101) {
			if verified(token, "bound", 400) || verified(token, "other", 101) {
				t.Fatal("unbound or expired")
			}
			return
		}
	}
	t.Fatal("challenge unreachable")
}

func TestHello(t *testing.T) {
	fp := ja4(&tls.ClientHelloInfo{CipherSuites: []uint16{0x0a0a, 0x1301, 0x1302}, ServerName: "example.test",
		SupportedVersions: []uint16{0x1a1a, 0x0304}, SupportedProtos: []string{"h2"}, Extensions: []uint16{0, 16, 23}})
	if !strings.HasPrefix(fp, "t13d0203h2_") {
		t.Fatal(fp)
	}
}

func TestHeaderOrder(t *testing.T) {
	h := []string{"Host", "Referer", "Accept", "Cookie", "User-Agent"}
	if got := ja4hAB("GET", "en-US,en;q=0.9", 1, 1, h); got != "ge11cr03enus_"+digest("Host,Accept,User-Agent") {
		t.Fatal(got)
	}
	a := ja4hAB("POST", "de", 2, 0, []string{":path", "accept", "user-agent"})
	b := ja4hAB("POST", "de", 2, 0, []string{"user-agent", "accept"})
	if !strings.HasPrefix(a, "po20nn02de00_") || a == b || ja4hAB("GET", "en", 1, 1, nil) != "" {
		t.Fatal(a, b)
	}
}

func TestSamplingLimits(t *testing.T) {
	for _, tc := range []struct {
		mime, input      string
		sample, observed bool
	}{
		{"application/json", `{"token":{"data":"private"},"password":"private","operationName":"Fetch"}`, true, true},
		{"application/graphql", "query Fetch { private }", false, true},
		{"application/x-www-form-urlencoded", "api_key=private&name=private", true, true},
		{"text/plain", strings.Repeat("private", 501), true, true},
		{"text/plain", "private", false, false},
		{"multipart/form-data; boundary=blob", "private", true, false},
		{"application/octet-stream", "private", true, false},
	} {
		kind := bodyKind(tc.mime, tc.sample)
		if (kind != "") != tc.observed {
			t.Fatal(tc.mime)
		}
		if kind == "" {
			continue
		}
		body := &tap{ReadCloser: io.NopCloser(strings.NewReader(tc.input)), kind: kind}
		got, err := io.ReadAll(body)
		if err != nil || string(got) != tc.input || len(body.buf) > 2048 {
			t.Fatal("body changed")
		}
		row := map[string]any{}
		body.metadata(row, tc.sample)
		b, err := json.Marshal(row)
		if err != nil || strings.Contains(string(b), "private") || (row["sample"] != nil) != tc.sample {
			t.Fatalf("unexpected metadata %s", b)
		}
		if kind == "json" && row["sample"].(map[string]string)["token"] != "[REDACTED]" {
			t.Fatal("sensitive type exposed")
		}
		if len(got) > 2048 && row["body_truncated"] != true {
			t.Fatal("missing truncation flag")
		}
	}
}

func TestRelativeTTL(t *testing.T) {
	for _, ttl := range []int64{-1, 0, 1, 7200, 7201} {
		s := snapshot{Until: 160, Rules: []rule{{ID: "r", Action: "shadow", Expression: good, TTL: ttl}}}
		err := s.compile(100)
		if ttl >= 1 && ttl <= 7200 {
			if err != nil || s.Rules[0].Expires != 100+ttl {
				t.Fatal(ttl, err)
			}
		} else if err == nil {
			t.Fatal("invalid relative TTL admitted")
		}
	}
	for _, r := range []rule{
		{ID: "r", Action: "block", TTL: 60, Expires: 120, Expression: good},
		{ID: "r", Action: "block", TTL: 60, Expression: `host in ["a","b"] && asn == 12 && ja4=="fp"`},
	} {
		s := snapshot{Until: 150, Rules: []rule{r}}
		if s.compile(100) == nil {
			t.Fatal("ambiguous envelope admitted")
		}
	}
}
