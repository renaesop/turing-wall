package control

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/renaesop/turing-wall/internal/logs"
)

func TestEventTimeReplay(t *testing.T) {
	path := filepath.Join(t.TempDir(), "input")
	const a = `{"ts":1200,"host":"private.test","method":"GET","path":"/future","status":404}` + "\n"
	const b = `{"ts":1199.5,"host":"private.test","method":"GET","path":"/current?key=secret","status":200}` + "\n"
	must(t, os.WriteFile(path, []byte(strings.Repeat(a, 5)+strings.Repeat(b, 5)), 0600))
	rows, err := readTrace(path)
	must(t, err)
	if rows[0].TS != 1199.5 || rows[0].Path != "/current" {
		t.Fatal("sort or query projection failed")
	}
	rows[1].normal = true
	var saved []WindowResult
	cfg := Config{Days: 7, Min: 5, Top: 5, WindowSeconds: 600}
	must(t, replayWindows(cfg, rows, 600, func(w WindowResult) error { saved = append(saved, w); return nil }))
	if len(saved) != 2 || saved[0].End != 1200 || saved[1].End != 1800 || saved[0].Counts != (Counts{4, 1}) || saved[1].Counts != (Counts{5, 0}) {
		t.Fatal(saved)
	}
	for i, w := range saved {
		if len(w.Candidates) != 1 || w.Candidates[0].Counts != w.Counts {
			t.Fatal("split, lost or duplicated mixed data")
		}
		c := w.Candidates[0]
		if c.Band != "unrated" || c.FirstTraceDelayMS == nil || *c.FirstTraceDelayMS-c.ReadyMS != []int64{500, 600000}[i] {
			t.Fatal("wrong delay or review")
		}
		var ev struct {
			N        int
			Statuses map[int]int
		}
		must(t, json.Unmarshal(c.Evidence, &ev))
		if ev.N != 5 || ev.Statuses[[]int{200, 404}[i]] != 5 {
			t.Fatal("window leakage")
		}
		result, _ := json.Marshal(w)
		for _, s := range []string{"private.test", "secret", "/future", "/current"} {
			if strings.Contains(string(result), s) {
				t.Fatal("private data in report")
			}
		}
	}
	if _, _, err := mix(rows, "", "unrelated", logs.Window); err == nil {
		t.Fatal("background on unrelated host")
	}
}

func TestGrowthRequiresSuccessfulProportionalTraffic(t *testing.T) {
	const start = 10 * logs.Day
	for _, tc := range []struct {
		name     string
		extra    string
		status   int
		observed bool
	}{
		{"same share", "", 200, true},
		{"error", "", 500, false},
		{"additional new route", "/new", 200, false},
		{"concentrated", "/a", 200, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var rows []requestMeta
			add := func(ts int, route string, n int) {
				for range n {
					rows = append(rows, requestMeta{TS: float64(ts), Host: "site", Method: "GET", Path: route, Status: 200})
				}
			}
			for day := 7; day >= 1; day-- {
				for _, path := range []string{"/a", "/b", "/c"} {
					add(start-day*logs.Day+1, path, 10)
				}
			}
			for _, path := range []string{"/a", "/b", "/c"} {
				add(start+10, path, 60)
			}
			if tc.extra != "" {
				add(start+10, tc.extra, 60)
			}
			rows[len(rows)-1].Status = tc.status
			must(t, replayWindows(Config{Days: 7, Top: 5, Min: 20}, rows, start, func(w WindowResult) error {
				if len(w.Candidates) != 1 {
					return fmt.Errorf("got %d candidates", len(w.Candidates))
				}
				c := w.Candidates[0]
				if (c.Status == "observed") != tc.observed || !c.Baseline || tc.observed && !strings.Contains(c.Reason, "33.33%") {
					t.Fatal(c.Status, c.Reason)
				}
				return nil
			}))
		})
	}
}

func TestBadTrace(t *testing.T) {
	file := filepath.Join(t.TempDir(), "input")
	for _, row := range []string{"", "{", `{"ts":1200,"host":"site","method":"GET","status":200}`} {
		must(t, os.WriteFile(file, []byte(row), 0600))
		if _, err := readTrace(file); err == nil {
			t.Fatal("incomplete trace accepted")
		}
	}
}

func TestShortReplayWindows(t *testing.T) {
	var rows []requestMeta
	for _, ts := range []float64{299.5, 300} {
		for range 5 {
			rows = append(rows, requestMeta{TS: ts, Host: "test", Method: "GET", Path: "/a", Status: 404})
		}
	}
	var out []WindowResult
	must(t, replayWindows(Config{WindowSeconds: 300, Days: 7, Top: 5, Min: 5}, rows, 0, func(w WindowResult) error { out = append(out, w); return nil }))
	if len(out) != 2 {
		t.Fatal(len(out))
	}
	for i, w := range out {
		if w.WindowSeconds != 300 || w.Trace != 5 || len(w.Candidates) != 1 || w.End != int64((i+1)*300) {
			t.Fatal(w)
		}
		c := w.Candidates[0]
		if c.FirstTraceDelayMS == nil || *c.FirstTraceDelayMS-c.ReadyMS != []int64{500, 300000}[i] {
			t.Fatal("wrong event time delay")
		}
	}
}

func TestHoldoutPreservesSharedRoutesAndGroundTruth(t *testing.T) {
	path := filepath.Join(t.TempDir(), "recorded")
	var b strings.Builder
	// An unlabeled history row is never counted. Eight requests are
	// evaluated in one window, across two ASNs with the same template.
	b.WriteString(`{"ts":1199,"host":"internal.test","method":"GET","path":"/cart/1","status":200,"asn":64512}` + "\n")
	for i := range 8 {
		label, asn := "benign", 64512
		if i < 3 {
			label = "malicious"
		}
		if i >= 6 {
			asn = 64513
		}
		fmt.Fprintf(&b, `{"ts":%d,"host":"internal.test","method":"GET","path":"/cart/%d?secret=raw","asn":%d,"status":404,"label":%q}`+"\n", 1200+i, i, asn, label)
	}
	b.WriteString(`{"ts":1209,"host":"internal.test","method":"GET","path":"/other","status":200,"asn":64512,"label":"benign"}` + "\n")
	must(t, os.WriteFile(path, []byte(b.String()), 0600))
	cfg := Config{Days: 7, Min: 5, Top: 5, WindowSeconds: 120}
	var got TimelineReport
	must(t, Holdout(cfg, path, 1200, func(w WindowResult) error {
		got.Add(w)
		if len(w.Candidates) != 1 {
			t.Fatal(w)
		}
		c := w.Candidates[0]
		if c.key.ASN != 64512 || c.key.Scope == "" || c.Counts != (Counts{Trace: 3, Normal: 3}) {
			t.Fatal(c)
		}
		payload, err := json.Marshal(w)
		must(t, err)
		for _, private := range []string{"internal.test", "secret", "label", "malicious", "benign"} {
			if strings.Contains(string(payload), private) {
				t.Fatal("private metadata in result", private)
			}
		}
		return nil
	}))
	if got.Windows != 1 || got.Requests != (Counts{Trace: 3, Normal: 6}) || got.Scored.Groups != 0 || got.Selected.Groups != 1 {
		t.Fatal(got)
	}
	for _, invalid := range []string{strings.Replace(b.String(), "malicious", "unknown", 1), strings.Replace(b.String(), "malicious", "", 1), strings.Split(b.String(), "\n")[0]} {
		must(t, os.WriteFile(path, []byte(invalid), 0600))
		if Holdout(cfg, path, 1200, func(WindowResult) error { t.Fatal("partially scored invalid input"); return nil }) == nil {
			t.Fatal("invalid holdout accepted")
		}
	}
}

func TestCoverageSeparatesIncompleteScores(t *testing.T) {
	score := .92
	var r TimelineReport
	r.Add(WindowResult{Counts: Counts{100, 10}, Candidates: []Candidate{
		{Observation: Observation{Confidence: &score, Band: "high"}, Counts: Counts{80, 1}},
		{Observation: Observation{ModelFailed: true, Confidence: &score, Assessment: &Assessment{.99, .95}, Band: "medium"}, Counts: Counts{2, 1}},
		{Observation: Observation{ModelFailed: true, Confidence: &score, Assessment: &Assessment{.92, .05}, Band: "high"}, Counts: Counts{3, 1}},
		{Observation: Observation{Band: "unrated"}, Counts: Counts{1, 1}},
	}})
	if r.Selected.Groups != 4 || r.Failed.Groups != 2 || r.Scored.Groups != 2 || r.High.Groups != 2 || r.High.Trace != 83 || r.High.Normal != 2 || r.LargestHighTrace != 80 {
		t.Fatal(r)
	}
}
