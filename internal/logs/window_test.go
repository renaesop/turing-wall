package logs

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestComparableWindows(t *testing.T) {
	const end = 10 * Day
	var rows strings.Builder
	for day := 0; day <= 7; day++ {
		for _, offset := range []int{121, 120, 119, 118, 117, 1, 0} {
			status := 200
			if day == 0 {
				status = 404
			}
			fmt.Fprintf(&rows, `{"ts":%d,"host":"example.test","path":"/a","status":%d}`+"\n", end-day*Day-offset, status)
		}
	}
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "a.jsonl"), []byte(rows.String()), 0600); err != nil {
		t.Fatal(err)
	}
	for _, seconds := range []int64{60, 120, 300, 600, 0} {
		s, err := OpenWindow(dir, end, false, seconds)
		if err != nil {
			t.Fatal(err)
		}
		groups, err := s.Groups(1, nil)
		s.Close()
		want := int64(6)
		if seconds == 120 || seconds == 0 {
			want = 5
		} else if seconds == 60 {
			want = 1
		}
		if err != nil || len(groups) != 1 || groups[0].N != want || groups[0].Baseline != float64(want) {
			t.Fatal(seconds, groups, err)
		}
	}
	for _, bad := range []int64{-1, 1, 121, 610} {
		if _, err := OpenWindow(dir, end, false, bad); err == nil {
			t.Fatal("accepted", bad)
		}
	}
}

func TestPartitionHistoryAndIdentity(t *testing.T) {
	const start = 10 * Day
	var rows strings.Builder
	add := func(ts int, method, path, fp string, status int) {
		fmt.Fprintf(&rows, `{"host":"site","ts":%d,"path":%q,"method":%q,"ja4":%q,"status":%d}`+"\n", ts, path, method, fp, status)
	}
	for d := 1; d <= 3; d++ {
		add(start-d*Day+3, "GET", "/regular", "", 200)
		add(start-d*Day+3, "POST", "/resource/1", "", 200)
	}
	add(start-1, "POST", "/resource/42", "", 200)
	for _, fp := range []string{"", "id"} {
		for i := range 6 {
			add(start+i, "POST", fmt.Sprintf("/resource/%d", i), fp, 404)
		}
		add(start+6, "GET", "/regular", fp, 200)
		add(start+6, "GET", "/new", fp, 200)
	}
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "rows.jsonl"), []byte(rows.String()), 0600); err != nil {
		t.Fatal(err)
	}
	s, err := OpenWindow(dir, start+120, false, 120)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	gs, err := s.Groups(5, nil)
	if err != nil || len(gs) != 2 {
		t.Fatal(gs, err)
	}
	for _, g := range gs {
		ev, err := s.Evidence(g.Key)
		if err != nil {
			t.Fatal(err)
		}
		if g.JA4 != "" {
			if g.Scope != "" || g.N != 8 || len(ev.Paths) != 3 {
				t.Fatal(g, ev)
			}
		} else if g.Scope == "" || g.Scope == Established || g.N != 6 || g.HistoryCount != 4 || g.RecentCount != 1 || g.DaysSeen != 3 || g.DailyPeak != 1 || g.Active != 6 || g.Peak != 1 || len(ev.Paths) != 1 || ev.Statuses[404] != 6 {
			t.Fatal(g, ev)
		}
	}
}

// Ordinary 404s should not send an entire diverse site to review, even
// with a shared network or fingerprint. A substantial change must surface.
func TestDiversityRequiresCorroboration(t *testing.T) {
	const start = 10 * Day
	for _, identity := range []string{`"asn":0`, `"asn":64512`, `"asn":64512,"ja4":"browser"`} {
		var rows strings.Builder
		for _, site := range []string{"steady", "errors", "redirects", "burst", "routine-errors"} {
			for day := 0; day <= 3; day++ {
				n := 100
				if day > 0 {
					// All 20 routes are established, but only three were
					// active in each corresponding time slot.
					n = 20
				}
				for i := range n {
					at := start - day*Day + i
					if day > 0 && i >= 3 {
						at += 600
					}
					status := 200
					switch {
					case site == "routine-errors" && i%3 == 0:
						status = 404
					case day == 0 && site == "errors" && i%5 == 0:
						status = 404
					case day == 0 && site == "steady" && i%25 == 0:
						status = 404
					case day == 0 && site == "redirects":
						status = 302
					case day == 0 && site == "burst":
						at = start
					}
					fmt.Fprintf(&rows, `{"ts":%d,"host":%q,"method":"GET","path":"/p%d","status":%d,%s}`+"\n", at, site, i%20, status, identity)
				}
			}
		}
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, "rows.jsonl"), []byte(rows.String()), 0600); err != nil {
			t.Fatal(err)
		}
		s, err := OpenWindow(dir, start+120, false, 120)
		if err != nil {
			t.Fatal(err)
		}
		gs, err := s.Groups(20, nil)
		s.Close()
		if err != nil {
			t.Fatal(err)
		}
		seen := map[string]bool{}
		for _, g := range gs {
			seen[g.Host] = true
			if g.Host == "errors" && (!g.ExcessErrors || g.FailureRate < 0.19) {
				t.Fatal("missing evidence", g)
			}
		}
		if len(seen) != 2 || !seen["errors"] || !seen["burst"] {
			t.Fatalf("%s: unexpected candidates %v", identity, gs)
		}
	}
}
