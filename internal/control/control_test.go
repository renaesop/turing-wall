package control

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/renaesop/turing-wall/internal/logs"
)

const testHost = "private.example.test"
const expr = `ja4 == "signal" && asn in [64512,64513] && path.startsWith("/api/")`

type fixture struct {
	*Control
	now      int64
	down     atomic.Bool
	snapshot atomic.Pointer[[]Rule]
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func setup(t *testing.T) *fixture {
	t.Helper()
	f := &fixture{now: time.Now().Unix() - 3}
	dir := t.TempDir()
	gateway := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "PUT" || r.URL.Path != "/turing-wall/rules" || r.Header.Get("Authorization") != "" {
			t.Error("unexpected admin request")
		}
		if f.down.Load() {
			fmt.Fprint(w, "{}")
			return
		}
		var msg struct {
			Rules   []Rule
			Until   int64
			Samples []Sample
		}
		if json.NewDecoder(r.Body).Decode(&msg) != nil || msg.Until == 0 {
			t.Error("missing snapshot")
			return
		}
		f.snapshot.Store(&msg.Rules)
		fmt.Fprintf(w, `{"count":%d}`, len(msg.Rules))
	}))
	t.Cleanup(gateway.Close)
	model := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		if r.URL.Path != "/v1/chat/completions" || r.Header.Get("Authorization") != "Bearer fake" {
			t.Error("unexpected reviewer request")
		}
		for _, s := range []string{testHost, "192.0.2.1", "phoenix", "secret"} {
			if strings.Contains(string(body), s) {
				t.Error("sensitive value in model request")
			}
		}
		var req struct {
			Format struct {
				Schema struct {
					Name   string
					Strict bool
				} `json:"json_schema"`
			} `json:"response_format"`
		}
		if json.Unmarshal(body, &req) != nil || !req.Format.Schema.Strict {
			t.Error("expected strict schema")
		}
		answer := `{"reason":"evidence","probability":0.99}`
		if strings.Contains(string(body), "probability of benign") {
			answer = `{"reason":"operations","probability":0.01}`
		}
		if req.Format.Schema.Name == "Draft" {
			b, _ := json.Marshal(map[string]string{"expression": expr})
			answer = string(b)
		}
		json.NewEncoder(w).Encode(map[string]any{"choices": []any{map[string]any{"message": map[string]any{"content": answer}}}})
	}))
	t.Cleanup(model.Close)
	var err error
	f.Control, err = New(Config{Token: strings.Repeat("x", 32), Admin: gateway.URL, ModelURL: model.URL + "/v1", ModelKey: "fake", Days: 7, Min: 20, Top: 5, LogDir: filepath.Join(dir, "logs"), StateDB: filepath.Join(dir, "control.sqlite")})
	must(t, err)
	t.Cleanup(func() { f.Close() })
	return f
}

func (f *fixture) write(t *testing.T, ts int64, status, n int, fp string) {
	file, err := os.OpenFile(filepath.Join(f.cfg.LogDir, "input.jsonl"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0600)
	must(t, err)
	for range n {
		_, err = fmt.Fprintf(file, `{"ts":%d,"host":%q,"path":"/api/phoenix/login?private=secret","ja4":%q,"asn":64512,"status":%d,"client_ip":"192.0.2.1","method":"POST"}`+"\n", ts, testHost, fp, status)
		must(t, err)
	}
	must(t, file.Close())
}

func live(t *testing.T) (*fixture, Event) {
	t.Helper()
	f := setup(t)
	for i := int64(1); i <= 7; i++ {
		f.write(t, f.now-i*logs.Day-100, 200, 1, "regular")
	}
	f.write(t, f.now-10, 403, 80, "signal")
	must(t, f.Scan(f.now))
	es, err := f.events("")
	must(t, err)
	if len(es) != 1 || es[0].Status != "pending" || es[0].Replay == nil || es[0].Replay.History != 7 || !es[0].Replay.Passed || es[0].Ops != "operations" {
		t.Fatalf("bad review: %+v", es)
	}
	return f, es[0]
}

func TestReviewLifecycle(t *testing.T) {
	f, e := live(t)
	if f.snapshot.Load() != nil || f.Action("block", e.ID, f.now, true) == nil || f.Action("block", e.ID, f.now+1201, false) == nil {
		t.Fatal("unauthorized block")
	}
	must(t, f.Action("block", e.ID, f.now, false))
	if rules := *f.snapshot.Load(); len(rules) != 1 || rules[0].Action != "block" {
		t.Fatal(rules)
	}
	must(t, f.Action("extend", e.ID, f.now, false))
	if (*f.snapshot.Load())[0].Expires != f.now+14400 {
		t.Fatal("expiry")
	}
	must(t, f.Action("revoke", e.ID, f.now, false))
	if len(*f.snapshot.Load()) > 0 {
		t.Fatal("rule still active")
	}
}

func TestRetirement(t *testing.T) {
	for _, tc := range []struct {
		offset int64
		reason string
	}{{1801, "idle"}, {7200, "expired"}, {20, "origin_5xx"}, {1250, "cold"}} {
		t.Run(tc.reason, func(t *testing.T) {
			f, e := live(t)
			must(t, f.Action("mode", "autonomous", f.now, false))
			must(t, f.Action("challenge", e.ID, f.now, true))
			if tc.offset == 20 {
				f.write(t, f.now+1, 503, 20, "signal")
			}
			must(t, f.Maintain(f.now+tc.offset))
			if len(*f.snapshot.Load()) != 0 {
				t.Fatal("stale rule")
			}
			var n int
			must(t, f.db.QueryRow("SELECT count(*) FROM audit WHERE operation=?", tc.reason).Scan(&n))
			if n == 0 {
				t.Fatal("missing audit")
			}
		})
	}
}

func TestGatewayFailure(t *testing.T) {
	f, e := live(t)
	f.down.Store(true)
	if f.Action("challenge", e.ID, f.now, false) == nil {
		t.Fatal("missing acknowledgement")
	}
	rs, err := f.rules()
	must(t, err)
	g, err := get(f.Control, "gateway", Gateway{})
	must(t, err)
	if len(rs) != 0 || g.OK {
		t.Fatal("rollback failed")
	}
}

func TestAutoNeverBlocks(t *testing.T) {
	f, _ := live(t)
	must(t, f.Action("mode", "autonomous", f.now, false))
	must(t, f.Scan(f.now+1))
	if s := f.snapshot.Load(); s == nil || len(*s) != 1 || (*s)[0].Action != "challenge" {
		t.Fatal("expected automatic challenge")
	}
	must(t, f.Action("emergency", "all", f.now+2, false))
	if len(*f.snapshot.Load()) != 0 {
		t.Fatal("emergency stop")
	}
}

func TestColdStartAndSparseHistory(t *testing.T) {
	f := setup(t)
	f.cfg.ModelURL = ""
	for i := int64(2); i <= 9; i++ {
		f.write(t, f.now-i*logs.Day-170, 200, 1, "regular")
	}
	f.write(t, f.now-1, 403, 50, "signal")
	must(t, f.Scan(f.now))
	events, err := f.events("")
	must(t, err)
	if len(events) != 1 || events[0].Status != "alert" || f.Action("mode", "autonomous", f.now, false) == nil || f.Action("block", events[0].ID, f.now, false) == nil {
		t.Fatal("cold baseline allowed")
	}
}

func TestConsole(t *testing.T) {
	f, e := live(t)
	handler := f.Handler()
	request := func(method, path string, auth, hx bool, status int) string {
		t.Helper()
		r := httptest.NewRequest(method, path, nil)
		if auth {
			r.SetBasicAuth("admin", f.cfg.Token)
		}
		if hx {
			r.Header.Set("HX-Request", "true")
		}
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		if w.Code != status {
			t.Fatalf("%s %d %s", path, w.Code, w.Body.String())
		}
		return w.Body.String()
	}
	request("GET", "/healthz", false, false, 200)
	request("GET", "/", false, false, 401)
	request("GET", "/static/wall.js", false, false, 401)
	for _, path := range []string{"/", "/triage", "/rules", "/profile", "/static/wall.css"} {
		body := request("GET", path, true, false, 200)
		if strings.Contains(body, "ZgotmplZ") || strings.Contains(body, f.cfg.Token) {
			t.Fatal("invalid template output")
		}
	}
	request("POST", "/actions/emergency/all", true, false, 403)
	request("POST", "/actions/benign/"+e.ID, true, true, 200)
	if !strings.Contains(request("GET", "/profile", true, false, 200), "Manually approved") {
		t.Fatal("missing override")
	}
	must(t, f.Scan(f.now+1))
	es, err := f.events("")
	must(t, err)
	if len(es) != 1 {
		t.Fatal("override ignored")
	}
	request("POST", "/actions/remove/"+tag(e.Group.Key), true, true, 200)
	must(t, f.Scan(f.now+2))
	es, err = f.events("")
	must(t, err)
	if len(es) != 2 {
		t.Fatal("override removal failed")
	}
}

func TestReleaseAndSampling(t *testing.T) {
	f := setup(t)
	f.cfg.Sampling = true
	f.cfg.ModelURL = ""
	f.cfg.Scripts = []string{"script"}
	file, err := os.Create(filepath.Join(f.cfg.LogDir, "traffic.jsonl"))
	must(t, err)
	for range 30 {
		fmt.Fprintf(file, `{"ts":%d,"path":"/new","host":"site","ja4":"release","asn":12,"status":403,"release":true}`+"\n", f.now-10)
		fmt.Fprintf(file, `{"ts":%d,"path":"/api","host":"site","ja4":"script","asn":12,"status":200,"ua":"Chrome/100"}`+"\n", f.now-10)
	}
	must(t, file.Close())
	must(t, f.Scan(f.now))
	es, err := f.events("")
	must(t, err)
	if len(es) != 1 || !es[0].Group.Mismatch || es[0].Group.JA4 != "script" {
		t.Fatalf("unexpected anomaly set %+v", es)
	}
	samples, err := get(f.Control, "samples", []Sample{})
	must(t, err)
	if len(samples) != 1 || samples[0].Expires != f.now+300 || samples[0].JA4 != "script" {
		t.Fatal(samples)
	}
	must(t, f.Action("emergency", "all", f.now, false))
	samples, err = get(f.Control, "samples", []Sample{})
	must(t, err)
	if len(samples) != 0 {
		t.Fatal("sampling continued after emergency stop")
	}
}

func TestInvalidModelOutput(t *testing.T) {
	f := setup(t)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `{"choices":[{"message":{"content":"{\"probability\":0.99,\"reason\":\"text\",\"action\":\"block\"}"}}]}`)
	}))
	defer server.Close()
	f.cfg.ModelURL = server.URL
	f.write(t, f.now-1, 403, 50, "signal")
	must(t, f.Scan(f.now))
	events, err := f.events("")
	must(t, err)
	if len(events) != 1 || events[0].Status != "alert" || events[0].Expression != "" || f.snapshot.Load() != nil {
		t.Fatal("model response bypassed schema validation")
	}
}

func TestStateSurvivesRestart(t *testing.T) {
	f, e := live(t)
	must(t, f.Action("challenge", e.ID, f.now, false))
	cfg := f.cfg
	must(t, f.Close())
	reopened, err := New(cfg)
	must(t, err)
	defer reopened.Close()
	must(t, reopened.Maintain(f.now+5))
	rs, err := reopened.rules()
	must(t, err)
	if len(rs) != 1 || rs[0].Action != "challenge" || rs[0].ID != e.ID {
		t.Fatal(rs)
	}
}

func TestStopDuringReview(t *testing.T) {
	f := setup(t)
	f.cfg.Sampling = true
	entered := make(chan struct{}, 2)
	resume := make(chan struct{})
	model := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		entered <- struct{}{}
		<-resume
		fmt.Fprint(w, `{"choices":[{"message":{"content":"{\"probability\":0.55,\"reason\":\"review\"}"}}]}`)
	}))
	defer model.Close()
	f.cfg.ModelURL = model.URL
	f.write(t, f.now-15, 403, 80, "signal")
	finished := make(chan error, 1)
	go func() { finished <- f.Scan(f.now) }()
	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		close(resume)
		t.Fatal("review never ran")
	}
	err := f.Action("emergency", "all", f.now+1, false)
	close(resume)
	must(t, err)
	must(t, <-finished)
	must(t, f.Scan(f.now+2))
	events, err := f.events("")
	must(t, err)
	v, err := f.page("overview", "", f.now+2)
	must(t, err)
	samples, err := get(f.Control, "samples", []Sample{})
	must(t, err)
	if !v.Hold || len(samples) != 0 || len(events) != 0 || len(*f.snapshot.Load()) != 0 {
		t.Fatal("review survived stop")
	}
	must(t, f.Action("mode", "shadow", f.now+3, false))
	f.cfg.ModelURL = ""
	must(t, f.Scan(f.now+4))
	events, err = f.events("")
	must(t, err)
	if len(events) != 1 {
		t.Fatal("observation did not resume")
	}
}

func TestEvaluationIsolation(t *testing.T) {
	f, e := live(t)
	cfg := f.cfg
	cfg.StateDB = filepath.Join(t.TempDir(), "unused.sqlite")
	cfg.Model = "local-fixture"
	cfg.Webhook = cfg.Admin
	rows, err := Evaluate(cfg, f.now)
	must(t, err)
	if len(rows) != 1 || !rows[0].Baseline || rows[0].Replay == nil || *rows[0].Replay != *e.Replay || f.snapshot.Load() != nil {
		t.Fatal("isolated replay diverged")
	}
	b, err := json.Marshal(rows)
	must(t, err)
	for _, secret := range []string{testHost, "phoenix", "192.0.2.1", e.ID, cfg.Token} {
		if strings.Contains(string(b), secret) {
			t.Fatal("unmasked evaluation output")
		}
	}
	if _, err := os.Stat(cfg.StateDB); !os.IsNotExist(err) {
		t.Fatal("evaluation opened SQLite")
	}
	cfg.ModelURL = ""
	rows, err = Evaluate(cfg, f.now)
	must(t, err)
	if len(rows) != 1 || rows[0].Confidence != nil || rows[0].Replay != nil {
		t.Fatal("statistics invoked reviewer")
	}
}
