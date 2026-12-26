package logs

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

// Only matching history is context. Never include it in current-window
// evidence, the request count or the current replay denominator.
func TestCrossWindowEvidence(t *testing.T) {
	const start = 12 * Day
	for _, tc := range []struct {
		name, host, ja4, method, path string
		asn, offset                   int
		release, eligible             bool
	}{
		{"inclusive start", "site", "client", "GET", "/orders/99", 64512, -600, false, true},
		{"different method", "site", "client", "POST", "/orders/23", 64512, -1, false, true},
		{"expired", "site", "client", "GET", "/orders/45", 64512, -601, false, false},
		{"other site", "other", "client", "GET", "/orders/45", 64512, -60, false, false},
		{"other client", "site", "other", "GET", "/orders/45", 64512, -60, false, false},
		{"other network", "site", "client", "GET", "/orders/45", 64513, -60, false, false},
		{"other path", "site", "client", "GET", "/other/45", 64512, -60, false, false},
		{"release", "site", "client", "GET", "/orders/45", 64512, -60, true, false},
		{"future", "site", "client", "GET", "/orders/45", 64512, 120, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			f, err := os.Create(filepath.Join(dir, "series.jsonl"))
			if err != nil {
				t.Fatal(err)
			}
			enc := json.NewEncoder(f)
			add := func(at int, host, ja4, method, path string, asn, status int, release bool) {
				t.Helper()
				if err := enc.Encode(map[string]any{"ts": start + at, "host": host, "ja4": ja4, "method": method, "path": path, "asn": asn, "status": status, "release": release}); err != nil {
					t.Fatal(err)
				}
			}
			for i := 0; i < 15; i++ {
				add(tc.offset, tc.host, tc.ja4, tc.method, tc.path, tc.asn, 403, tc.release)
			}
			add(-240, "site", "client", "GET", "/orders/12", 64512, 500, false)
			add(-120, "site", "client", "GET", "/orders/88", 64512, 500, false)
			for i := 0; i < 3; i++ {
				add(i, "site", "client", "GET", "/orders/42", 64512, 200, false)
			}
			if err := f.Close(); err != nil {
				t.Fatal(err)
			}
			s, err := OpenWindow(dir, start+120, false, 120)
			if err != nil {
				t.Fatal(err)
			}
			defer s.Close()
			gs, err := s.Groups(20, nil)
			if err != nil {
				t.Fatal(err)
			}
			if !tc.eligible {
				if len(gs) != 0 {
					t.Fatalf("unrelated context qualified a group: %+v", gs)
				}
				return
			}
			if len(gs) != 1 {
				t.Fatalf("expected one group, got %+v", gs)
			}
			g := gs[0]
			if g.N != 3 || g.Standard || !g.Recurring || g.Cluster || !g.ReviewOnly() || g.PriorN != 17 || g.Prior4xx != 15 || g.Prior5xx != 2 || g.PriorWindows < 2 || g.PriorPaths != 1 || g.MixedStatusPaths != 1 {
				t.Fatal(g)
			}
			ev, err := s.Evidence(g.Key)
			if err != nil || len(ev.Statuses) != 1 || ev.Statuses[200] != 3 || len(ev.Paths) != 1 || ev.Paths[0].N != 3 {
				t.Fatal(ev, err)
			}
		})
	}
}

func TestSparseFamily(t *testing.T) {
	dir := t.TempDir()
	f, err := os.Create(filepath.Join(dir, "series.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	for i, r := range []struct {
		path string
		code int
	}{
		{"/data/", 200}, {"/data/item", 200}, {"/data/other", 404}, {"/dataset/unrelated", 200},
	} {
		fmt.Fprintf(f, `{"ts":%d,"host":"site","method":"GET","path":%q,"status":%d}`+"\n", 101+i, r.path, r.code)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	s, err := OpenWindow(dir, 200, false, 120)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	groups, err := s.Groups(20, nil)
	if err != nil || len(groups) != 1 {
		t.Fatal(groups, err)
	}
	g := groups[0]
	if g.N != 3 || g.PriorN != 0 || g.Standard || !g.Cluster || !g.DirectoryWalk || !g.ReviewOnly() {
		t.Fatal(g)
	}
}

func TestConcentratedRouteThreshold(t *testing.T) {
	dir := t.TempDir()
	f, err := os.Create(filepath.Join(dir, "events.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	for _, n := range []int{49, 50} {
		for i := 0; i < n; i++ {
			fmt.Fprintf(f, `{"ts":20,"host":"site%d","method":"POST","path":"/write","status":200}`+"\n", n)
		}
		fmt.Fprintf(f, `{"ts":21,"host":"site%d","method":"GET","path":"/misc","status":200}`+"\n", n)
	}
	if err = f.Close(); err != nil {
		t.Fatal(err)
	}
	s, err := OpenWindow(dir, 120, false, 120)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	groups, err := s.Groups(5, nil)
	if err != nil || len(groups) != 2 {
		t.Fatal(groups, err)
	}
	for _, g := range groups {
		if (g.N == 50) != g.Compact || g.DistinctRoutes != 1 {
			t.Fatalf("unexpected summary selection: %+v", g)
		}
	}
}

func TestRouteSequenceOrderAndBoundaries(t *testing.T) {
	dir := t.TempDir()
	f, err := os.Create(filepath.Join(dir, "log.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	emit := func(at int, method, path string, status int) {
		fmt.Fprintf(f, `{"ts":%d,"host":"site","method":%q,"path":%q,"status":%d}`+"\n", 1000+at, method, path, status)
	}
	emit(-601, "POST", "/reports/a", 500)
	emit(-600, "GET", "/reports/a", 404)
	emit(0, "GET", "/reports/", 200)
	emit(3, "POST", "/reports/a", 200)
	emit(4, "GET", "/reports/a", 200)
	emit(8, "GET", "/reports/b", 404)
	emit(8, "POST", "/reports/b", 200)
	emit(120, "GET", "/reports/b", 200)
	if err = f.Close(); err != nil {
		t.Fatal(err)
	}
	s, err := OpenWindow(dir, 1120, false, 120)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	gs, err := s.Groups(20, nil)
	if err != nil || len(gs) != 1 || !gs[0].ShowSequence() {
		t.Fatal(gs, err)
	}
	ev, err := s.Evidence(gs[0].Key)
	if err != nil || len(ev.Sequences) != 3 {
		t.Fatal(ev, err)
	}
	a := ev.Sequences[0]
	if a.Path != "/reports/a" || a.FirstOffset != -600 || a.LastOffset != 4 || a.PriorReads != 1 || a.PriorErrors != 1 || a.PriorWrites != 0 || a.Reads != 1 || a.Writes != 1 || !a.ReadBeforeWrite || !a.WriteBeforeRead || !a.SuccessAfterError {
		t.Fatal(a)
	}
	b := ev.Sequences[1]
	if b.Path != "/reports/b" || b.ReadBeforeWrite || b.WriteBeforeRead || b.SuccessAfterError || b.LastOffset != 8 {
		t.Fatal("claimed order for simultaneous or future events", b)
	}
}

func TestFamilyHistoryStaysWithinNetwork(t *testing.T) {
	dir := t.TempDir()
	f, err := os.Create(filepath.Join(dir, "network.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	emit := func(at, asn int, path string, status int) {
		fmt.Fprintf(f, `{"ts":%d,"host":"site","asn":%d,"method":"GET","path":%q,"status":%d}`+"\n", at, asn, path, status)
	}
	// The second network has its own activity on the same templates.
	for _, asn := range []int{0, 64512, 64513} {
		emit(995, asn, "/reports/a", 404)
		emit(1000, asn, "/reports/", 200)
		emit(1001, asn, "/reports/a", 200)
		emit(1002, asn, "/reports/b", 200)
	}
	emit(992, 64513, "/reports/a", 404)
	if err = f.Close(); err != nil {
		t.Fatal(err)
	}
	s, err := OpenWindow(dir, 1120, false, 120)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	gs, err := s.Groups(20, nil)
	if err != nil || len(gs) != 3 {
		t.Fatal(err, gs)
	}
	for _, g := range gs {
		want := 1
		if g.ASN == 64513 {
			want = 2
		}
		if !g.IsFamily() || g.N != 3 || g.PriorN != int64(want) || !g.ReviewOnly() {
			t.Fatal(g)
		}
		ev, err := s.Evidence(g.Key)
		if err != nil || len(ev.Sequences) != 3 || ev.Sequences[0].PriorErrors != want || !ev.Sequences[0].SuccessAfterError {
			t.Fatal(err, ev.Sequences)
		}
	}
}
