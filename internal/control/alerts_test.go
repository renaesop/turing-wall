package control

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/renaesop/turing-wall/internal/logs"
	"github.com/renaesop/turing-wall/internal/policy"
)

func TestSlackApproval(t *testing.T) {
	f, e := live(t)
	f.cfg.SlackSecret = strings.Repeat("test", 8)
	f.cfg.SlackTeam = "T01"
	f.cfg.SlackApprovers = []string{"U01"}
	f.cfg.WebhookKind = "slack"
	f.cfg.Webhook = "https://hooks.example.test/alerts"
	must(t, validateAlerts(f.cfg))
	handler := f.Handler()
	invoke := func(user, team, id, key string, age int64, want int) {
		t.Helper()
		payload := fmt.Sprintf(`{"type":"block_actions","team":{"id":%q},"user":{"id":%q},"actions":[{"action_id":%q,"value":%q}]}`, team, user, id, e.ID)
		body := url.Values{"payload": {payload}}.Encode()
		stamp := fmt.Sprint(time.Now().Unix() - age)
		mac := hmac.New(sha256.New, []byte(key))
		fmt.Fprintf(mac, "v0:%s:%s", stamp, body)
		req := httptest.NewRequest("POST", "/callbacks/slack", strings.NewReader(body))
		req.Header.Set("X-Slack-Request-Timestamp", stamp)
		req.Header.Set("X-Slack-Signature", "v0="+hex.EncodeToString(mac.Sum(nil)))
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, req)
		if w.Code != want {
			t.Fatalf("received %d, want %d", w.Code, want)
		}
	}
	key := f.cfg.SlackSecret
	invoke("U01", "T01", slackAction, "wrong-key", 0, 403)
	invoke("U02", "T01", slackAction, key, 0, 403)
	invoke("U01", "T02", slackAction, key, 0, 403)
	invoke("U01", "T01", slackAction, key, 301, 403)
	invoke("U01", "T01", "block", key, 0, 403)
	if f.snapshot.Load() != nil {
		t.Fatal("unexpected rule update")
	}
	invoke("U01", "T01", slackAction, key, 0, 200)
	invoke("U01", "T01", slackAction, key, 0, 409)
	rules := *f.snapshot.Load()
	if len(rules) != 1 || rules[0].Action != "challenge" {
		t.Fatal("unapproved action")
	}
	var n int
	must(t, f.db.QueryRow("SELECT count(*) FROM audit WHERE operation='slack/U01/challenge'").Scan(&n))
	if n != 1 {
		t.Fatal(n)
	}
}
func TestAlertsUseMaskedEvidence(t *testing.T) {
	f, e := live(t)
	f.cfg.SlackSecret = strings.Repeat("test", 8)
	f.cfg.PagerDutyKey = "routing-test"
	for _, kind := range []string{"slack", "feishu", "pagerduty"} {
		f.cfg.WebhookKind = kind
		b, err := json.Marshal(f.alertPayload(e, "https://console.example/triage"))
		must(t, err)
		for _, private := range []string{testHost, "192.0.2.1", "phoenix", f.cfg.SlackSecret, f.cfg.Token} {
			if strings.Contains(string(b), private) {
				t.Fatalf("%s disclosed private field", kind)
			}
		}
		if !strings.Contains(string(b), "0.0000%") || !strings.Contains(string(b), "100.00%") || !strings.Contains(string(b), "https://console.example/triage") {
			t.Fatal(kind)
		}
		if strings.Contains(string(b), slackAction) != (kind == "slack") {
			t.Fatal("wrong approval action")
		}
	}
}
func TestUncertainReview(t *testing.T) {
	f := setup(t)
	remote := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `{"choices":[{"message":{"content":"{\"probability\":0.5,\"reason\":\"inconclusive\"}"}}]}`)
	}))
	defer remote.Close()
	f.cfg.ModelURL = remote.URL
	f.write(t, f.now-2, 404, 60, "unclassified")
	must(t, f.Scan(f.now))
	events, err := f.events("")
	must(t, err)
	if len(events) != 1 || events[0].Status != "needs_review" || events[0].Draft != "" || events[0].Replay != nil {
		t.Fatal(events)
	}
	if f.Action("challenge", events[0].ID, f.now, false) == nil {
		t.Fatal("uncertain rule accepted")
	}
	must(t, f.Action("benign", events[0].ID, f.now, false))
}
func TestEvidenceLimit(t *testing.T) {
	k := logs.Key{Host: "private.test", JA4: "test"}
	g := logs.Group{Key: k, Endpoint: strings.Repeat("/api", 3000)}
	ev := logs.Evidence{}
	for i := 0; i < 20; i++ {
		ev.Paths = append(ev.Paths, logs.PathCount{Path: strings.Repeat("/private", 400)})
	}
	s, r := summarize(g, ev, logs.Profile{}, policy.NewMapping())
	if len(s) > 2048 || len(r) > 2048 || strings.Contains(s, "private") || !json.Valid([]byte(s)) {
		t.Fatal("unbounded metadata")
	}
}
