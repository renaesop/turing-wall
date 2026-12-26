package control

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/renaesop/turing-wall/internal/logs"
)

func TestConfidenceBoundaries(t *testing.T) {
	for _, tc := range []struct {
		threat, benign             float64
		band                       string
		disputed, challenge, block bool
	}{
		{.39, .1, "low", false, false, false},
		{.40, .1, "medium", false, false, false},
		{.75, .1, "medium", false, false, false},
		{.76, .1, "high", false, true, false},
		{.90, .10, "very_high", false, true, true},
		{.99, .15, "high", false, true, false},
		{.99, .25, "medium", false, false, false},
		{.95, .87, "low", true, false, false},
	} {
		a := Assessment{tc.threat, tc.benign}
		e := Event{Assessment: &a, Confidence: a.score(), Group: logs.Group{Scan: true, Spread: true}}
		if e.Band() != tc.band || e.Disputed() != tc.disputed || e.CanChallenge() != tc.challenge || e.StrongEvidence() != tc.block {
			t.Errorf("bad policy for %+v", tc)
		}
		e.Group.Scan = false
		if e.StrongEvidence() {
			t.Fatal("one signal allowed a block")
		}
	}
	for _, e := range []Event{{Confidence: 1}, {Assessment: &Assessment{.2, 0}, Confidence: 1}, {Assessment: &Assessment{2, 0}, Confidence: 1}} {
		if e.Band() != "unrated" || e.CanChallenge() || e.StrongEvidence() {
			t.Fatal("unverified score allowed")
		}
	}
}

func TestApprovalRechecksStoredEvidence(t *testing.T) {
	f, e := live(t)
	e.Assessment = &Assessment{.86, .1}
	e.Confidence = e.Assessment.score()
	data, err := json.Marshal(e)
	must(t, err)
	_, err = f.db.Exec("UPDATE events SET payload=? WHERE id=?", string(data), e.ID)
	must(t, err)
	must(t, f.Action("mode", "autonomous", f.now, false))
	if f.Action("challenge", e.ID, f.now, true) == nil || f.Action("block", e.ID, f.now, false) == nil {
		t.Fatal("high score exceeded manual challenge authority")
	}
	must(t, f.Action("challenge", e.ID, f.now, false))
}

func TestReviewWithoutIdentity(t *testing.T) {
	for _, disputed := range []bool{false, true} {
		f := setup(t)
		var calls atomic.Int32
		m := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			calls.Add(1)
			var b struct{ Messages []struct{ Content string } }
			if json.NewDecoder(r.Body).Decode(&b) != nil || len(b.Messages) != 2 {
				t.Error("bad request")
				return
			}
			if strings.Contains(b.Messages[1].Content, "ip_") || strings.Contains(b.Messages[1].Content, `"ips"`) {
				t.Error("fabricated IP evidence")
			}
			p := .93
			if !disputed && strings.Contains(b.Messages[0].Content, "probability of benign") {
				p = .05
			}
			fmt.Fprintf(w, `{"choices":[{"message":{"content":"{\"probability\":%g,\"reason\":\"test\"}"}}]}`, p)
		}))
		defer m.Close()
		f.cfg.ModelURL = m.URL
		f.cfg.Model = "test"
		rows := make([]requestMeta, 20)
		for i := range rows {
			rows[i] = requestMeta{TS: 1199, Host: testHost, Method: "GET", Path: "/", Status: 404}
		}
		must(t, replayWindows(f.cfg, rows, 1080, func(w WindowResult) error {
			if len(w.Candidates) != 1 {
				t.Fatal("expected one candidate")
			}
			got := w.Candidates[0]
			if got.Disputed != disputed || (got.Arbitration != nil) != disputed || got.Band != "very_high" || got.Assessment == nil || got.ModelFailed || got.Replay != nil {
				t.Fatal(got)
			}
			if disputed != strings.Contains(got.Reason, "Conflicting") || !disputed && !strings.Contains(got.Reason, "fingerprint") {
				t.Fatal(got.Reason)
			}
			return nil
		}))
		want := int32(2)
		if disputed {
			want++
		}
		if calls.Load() != want {
			t.Fatal("unexpected drafting request")
		}
	}
}

func TestBlindReviewFailureKeepsBothExplanations(t *testing.T) {
	f := setup(t)
	var calls atomic.Int32
	model := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		var req struct{ Messages []struct{ Content string } }
		if json.NewDecoder(r.Body).Decode(&req) != nil || len(req.Messages) != 2 {
			t.Error("bad message")
			return
		}
		if strings.Contains(req.Messages[0].Content, "Independent adjudication") {
			if strings.Contains(fmt.Sprint(req.Messages), "initial verdict") {
				t.Error("review was not blind")
			}
			http.Error(w, "unavailable", 503)
			return
		}
		fmt.Fprint(w, `{"choices":[{"message":{"content":"{\"probability\":0.94,\"reason\":\"initial verdict\"}"}}]}`)
	}))
	defer model.Close()
	f.cfg.ModelURL = model.URL
	f.write(t, f.now-5, 403, 50, "signal")
	must(t, f.Scan(f.now))
	events, err := f.events("")
	must(t, err)
	if len(events) != 1 || calls.Load() != 3 {
		t.Fatal("expected a pair and one independent review")
	}
	e := events[0]
	if e.Red != "initial verdict" || e.Ops != "initial verdict" || !e.ModelFailed || e.Status != "needs_review" || e.Arbitration != nil || e.CanChallenge() || e.StrongEvidence() || e.Draft != "" || e.Replay != nil {
		t.Fatal("incomplete review lost evidence or allowed enforcement")
	}
}
