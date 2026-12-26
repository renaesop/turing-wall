package control

import (
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/renaesop/turing-wall/internal/logs"
	"github.com/renaesop/turing-wall/internal/policy"
)

func TestWindowAttributionKeepsSingletonsSeparate(t *testing.T) {
	const start = 10 * logs.Day
	var rows []requestMeta
	add := func(ts int, path string, status int, normal bool) {
		rows = append(rows, requestMeta{TS: float64(ts), Host: testHost, Path: path, Method: "GET", Status: status, normal: normal})
	}
	for d := 4; d > 0; d-- {
		add(start-logs.Day*d+1, "/regular", 200, true)
	}
	for i := 0; i < 17; i++ {
		add(start-400+i, "/nonpublic-fixture-token/5", 404, false)
	}
	add(start, "/regular", 200, true)
	for i := 0; i < 30; i++ {
		add(start+i, fmt.Sprintf("/article%d/item", i), 200, true)
		if i < 3 {
			add(start+i, "/nonpublic-fixture-token/42", 200, false)
		}
	}
	must(t, replayWindows(Config{Top: 5, Days: 7, Min: 20, WindowSeconds: 120}, rows, start, func(w WindowResult) error {
		if w.Counts != (Counts{3, 31}) || len(w.Candidates) != 1 {
			t.Fatal(w)
		}
		c := w.Candidates[0]
		if c.Counts != (Counts{3, 0}) || *c.FirstTraceDelayMS-c.ReadyMS != 120000 {
			t.Fatal(c)
		}
		var ev struct {
			Recurring bool
			Prior     struct{ Requests, Windows int }
			N         int
		}
		must(t, json.Unmarshal(c.Evidence, &ev))
		if !ev.Recurring || ev.Prior.Requests != 17 || ev.Prior.Windows != 1 || ev.N != 3 || strings.Contains(string(c.Evidence), "nonpublic-fixture-token") || strings.Contains(string(c.Evidence), c.key.Scope) && c.key.Scope != "" {
			t.Fatal(string(c.Evidence))
		}
		return nil
	}))
}

func TestCorrelationCannotAuthorizeRules(t *testing.T) {
	for _, g := range []logs.Group{
		{Recurring: true, Scan: true, Spread: true},
		{Cluster: true, Scan: true, Spread: true},
		{Key: logs.Key{Scope: logs.FamilyPrefix + "opaque"}, Standard: true, Scan: true, Spread: true},
		{Key: logs.Key{Scope: logs.Isolated}, Standard: true, Scan: true, Spread: true},
	} {
		e := Event{Assessment: &Assessment{.99, .01}, Confidence: .99, Group: g}
		if e.Band() != "very_high" || e.CanChallenge() || e.StrongEvidence() {
			t.Fatal("advisory evidence changed enforcement authority", g)
		}
	}
}

func TestCorrelatedReviewInConsole(t *testing.T) {
	f := setup(t)
	for d := int64(1); d <= 7; d++ {
		f.write(t, f.now-d*logs.Day-100, 200, 1, "regular")
	}
	f.write(t, f.now-130, 403, 17, "signal")
	f.write(t, f.now-4, 403, 3, "signal")
	must(t, f.Scan(f.now))
	es, err := f.events("")
	must(t, err)
	if len(es) != 1 || es[0].Band() != "very_high" || es[0].Status != "needs_review" || es[0].Draft != "" || es[0].Replay != nil {
		t.Fatalf("unexpected treatment of correlated requests: %+v", es)
	}
	r := httptest.NewRequest("GET", "/triage", nil)
	r.SetBasicAuth("admin", f.cfg.Token)
	res := httptest.NewRecorder()
	f.Handler().ServeHTTP(res, r)
	page := res.Body.String()
	for _, expected := range []string{"Current window · 3 requests", "Previous ten minutes · 17 requests", "cross-window activity", "Manual inspection only"} {
		if res.Code != 200 || !strings.Contains(page, expected) {
			t.Fatalf("missing evidence: %s", expected)
		}
	}
	if strings.Contains(page, "/actions/challenge/") || strings.Contains(page, "/actions/block/") {
		t.Fatal("unexpected approval controls")
	}
}

func TestCompactSummaryRetainsRouteHistory(t *testing.T) {
	g := logs.Group{Key: logs.Key{Host: testHost, Scope: "opaque"}, N: 200, RecentCount: 23, HistoryCount: 41, NeighboringErrors: 201, PriorN: 57}
	for _, mode := range []bool{false, true} {
		g.Compact = mode
		summary, _ := summarize(g, logs.Evidence{}, logs.Profile{}, policy.NewMapping())
		var ev map[string]any
		must(t, json.Unmarshal([]byte(summary), &ev))
		if ev["route_requests_prior_10m"] != 23.0 || ev["route_requests_prior_7d"] != 41.0 || (ev["context"] != nil) == mode || (ev["prior"] != nil) == mode {
			t.Fatal(summary)
		}
	}
}

func TestSequenceBudgetAndPrivacy(t *testing.T) {
	g := logs.Group{Key: logs.Key{Host: testHost, Scope: logs.FamilyPrefix + "opaque"}, MixedPaths: 1, MixedStatusPaths: 1}
	ev := logs.Evidence{Sequences: []logs.RouteSequence{
		{Path: "/hidden-tenant/42?key=credential", FirstOffset: -44, LastOffset: 2, PriorReads: 1, Writes: 1, ReadBeforeWrite: true},
		{Path: strings.Repeat("/api", 2048)},
	}}
	summary, _ := summarize(g, ev, logs.Profile{}, policy.NewMapping())
	var msg struct{ Sequence [][]any }
	must(t, json.Unmarshal([]byte(summary), &msg))
	if len(summary) > 2048 || len(msg.Sequence) != 1 || strings.Contains(summary, "hidden-tenant") || strings.Contains(summary, "credential") || strings.Contains(summary, "opaque") {
		t.Fatal("unbounded or sensitive sequence evidence")
	}
}
