package control

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/renaesop/turing-wall/internal/logs"
	"github.com/renaesop/turing-wall/internal/policy"
)

func TestAnonymousAttribution(t *testing.T) {
	const start = 10 * logs.Day
	var rows []requestMeta
	add := func(ts int, method, path string, status int, normal bool) {
		rows = append(rows, requestMeta{TS: float64(ts), Host: testHost, Method: method, Path: path, Status: status, normal: normal})
	}
	// One route is established. A different method on it must not inherit its history.
	for d := 3; d > 0; d-- {
		add(start-d*logs.Day+30, "GET", "/known/1", 200, true)
	}
	for i := 0; i < 4; i++ {
		add(start+1, "GET", "/known/7", 200, true)
	}
	for i := 0; i < 5; i++ {
		path := fmt.Sprintf("/new/r%d", i)
		if i == 0 {
			path = "/known/4"
		}
		add(start+2, "POST", path, 404, false)
	}
	// Both request streams share the same template. Its score is lower than the scan's.
	for i := 0; i < 8; i++ {
		add(start+3, "GET", fmt.Sprintf("/busy/%d", i), 200, i == 7)
	}
	for _, top := range []int{1, 5} {
		must(t, replayWindows(Config{Days: 7, Min: 5, Top: top}, rows, start, func(w WindowResult) error {
			if w.Counts != (Counts{12, 5}) || len(w.Candidates) != min(top, 2) {
				t.Fatal(w)
			}
			scan := w.Candidates[0]
			if scan.Counts != (Counts{5, 0}) || scan.key.Scope != "" || *scan.FirstTraceDelayMS-scan.ReadyMS != 118000 {
				t.Fatal(scan)
			}
			if top == 1 {
				return nil
			}
			busy := w.Candidates[1]
			if busy.Counts != (Counts{7, 1}) || busy.key.Scope == "" || busy.key.Scope == logs.Established || *busy.TraceP50MS-busy.ReadyMS != 117000 {
				t.Fatal(busy)
			}
			var m map[string]any
			must(t, json.Unmarshal(busy.Evidence, &m))
			if m["group_by"] != "method_route" || m["n"] != 8.0 || m["dominant_method"] != "GET" || m["peak_per_sec"] != 8.0 || m["window_seconds"] != 120.0 || m["active_seconds"] != 1.0 || m["distinct_routes"] != 1.0 {
				t.Fatal(m)
			}
			return nil
		}))
	}
}

func TestBoundedReviewEvidence(t *testing.T) {
	g := logs.Group{DominantMethod: "LEAK_ME", Key: logs.Key{Host: testHost, Scope: "PRIVATE_SCOPE"}, Endpoint: strings.Repeat("/api", 1000)}
	ev := logs.Evidence{Paths: []logs.PathCount{{Path: g.Endpoint, N: 10}}}
	summary, _ := summarize(g, ev, logs.Profile{}, policy.NewMapping())
	if len(summary) > 2048 || !json.Valid([]byte(summary)) || strings.Contains(summary, "LEAK_ME") || strings.Contains(summary, "PRIVATE_SCOPE") || strings.Contains(summary, testHost) {
		t.Fatal("invalid or sensitive review evidence")
	}
}

func TestArbitrationIsAlertOnly(t *testing.T) {
	for _, tc := range []struct {
		threat, benign, third, want float64
		band                        string
	}{
		{.98, .95, .92, .92, "very_high"},
		{.35, .02, .83, .83, "high"},
		{.94, .50, .40, .50, "medium"},
		{.75, .10, .75, .75, "medium"},
		{.93, .90, 1.1, -1, "unrated"},
		{.93, .01, .95, -1, "unrated"},
	} {
		e := Event{Group: logs.Group{Scan: true, Spread: true}, Assessment: &Assessment{tc.threat, tc.benign}, Arbitration: &tc.third, Confidence: tc.want}
		if e.reviewScore() != tc.want || e.Band() != tc.band || e.CanChallenge() || e.StrongEvidence() {
			t.Fatalf("invalid arbitration policy for %+v", tc)
		}
		e.Confidence = 1
		if e.Band() != "unrated" {
			t.Fatal("accepted an inconsistent stored score")
		}
	}
}
