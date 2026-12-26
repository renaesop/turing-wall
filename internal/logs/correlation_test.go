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

// Identical totals can indicate very different activity. Keep a sparse
// continuation available for review without relaxing the broad rate test.
func TestSparseContinuation(t *testing.T) {
	const start = 12 * Day
	for _, tc := range []struct {
		name                           string
		first, second, current         int
		otherPath, priorBaseline, want bool
	}{
		{"spans slots", -260, 503, 200, false, false, true},
		{"one slot", -50, 503, 200, false, false, false},
		{"ordinary misses", -260, 404, 200, false, false, false},
		{"no recovery", -260, 503, 304, false, false, false},
		{"distinct template", -260, 503, 200, true, false, false},
		{"matching history", -260, 503, 200, false, true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			f, err := os.Create(filepath.Join(dir, "sparse.jsonl"))
			if err != nil {
				t.Fatal(err)
			}
			emit := func(offset, status int, path string) {
				fmt.Fprintf(f, `{"ts":%d,"host":"site","ja4":"a","asn":64512,"method":"GET","path":%q,"status":%d}`+"\n", start+offset, path, status)
			}
			first := "/jobs/17"
			if tc.otherPath {
				first = "/unrelated"
			}
			emit(tc.first, 404, first)
			for i := 0; i < 48; i++ {
				emit(-120+i, 200, "/jobs/29")
			}
			emit(-8, tc.second, "/jobs/18")
			if tc.priorBaseline {
				emit(-Day+1, 200, "/jobs/35")
			}
			emit(2, tc.current, "/jobs/21")
			emit(3, tc.current, "/jobs/22")
			if err = f.Close(); err != nil {
				t.Fatal(err)
			}
			s, err := OpenWindow(dir, start+120, false, 120)
			if err != nil {
				t.Fatal(err)
			}
			defer s.Close()
			g, err := s.Groups(20, nil)
			if err != nil {
				t.Fatal(err)
			}
			if !tc.want {
				if len(g) > 0 {
					t.Fatal("unrelated history qualified", g)
				}
				return
			}
			if len(g) != 1 || !g[0].Recurring || !g[0].HasProgression() || !g[0].ReviewOnly() || g[0].ExcessLinked || g[0].PriorFailureWindows != 2 || g[0].ResumedPaths != 1 || g[0].PriorN != 50 || g[0].N != 2 {
				t.Fatal(g)
			}
		})
	}
}

func TestOrderedWrites(t *testing.T) {
	const start = 12 * Day
	dir := t.TempDir()
	f, err := os.Create(filepath.Join(dir, "order.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	emit := func(host, method, path string, offset, status int) {
		fmt.Fprintf(f, `{"ts":%d,"host":%q,"method":%q,"path":%q,"status":%d}`+"\n", start+offset, host, method, path, status)
	}
	for _, tc := range []struct {
		name, parent string
		at           int
	}{
		{"ordered", "/jobs/team/", -4},
		{"other", "/jobs/other/", -4},
		{"tied", "/jobs/team/", 1},
		{"reversed", "/jobs/team/", 3},
	} {
		emit(tc.name, "GET", tc.parent, tc.at, 403)
		emit(tc.name, "GET", "/jobs/team/item", tc.at, 404)
		for i := 0; i < 5; i++ {
			emit(tc.name, "PUT", "/jobs/team/item", 1, 201)
		}
		emit(tc.name, "PUT", "/jobs/team/item", 1, 500)
		// An active sibling keeps the group in the route family.
		emit(tc.name, "GET", "/jobs/team/index", 2, 200)
	}
	if err = f.Close(); err != nil {
		t.Fatal(err)
	}
	s, err := OpenWindow(dir, start+120, false, 120)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	g, err := s.Groups(5, nil)
	if err != nil || len(g) != 4 {
		t.Fatal(g, err)
	}
	for _, grp := range g {
		var reads, parent int64
		if grp.Host == "ordered" || grp.Host == "other" {
			reads = 5
		}
		if grp.Host == "ordered" {
			parent = 5
		}
		if grp.WritesAfterFailedRead != reads || grp.WritesAfterParentDenial != parent || grp.CurrentLinkedWrites != parent || !grp.ReviewOnly() {
			t.Fatal(grp)
		}
	}
}

func TestOlderFamilyContext(t *testing.T) {
	const start = 12 * Day
	dir := t.TempDir()
	f, err := os.Create(filepath.Join(dir, "earlier.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	emit := func(at, asn int, path string, code int, release bool, fp, method string) {
		fmt.Fprintf(f, `{"ts":%d,"host":"a","asn":%d,"path":%q,"status":%d,"release":%t,"ja4":%q,"method":%q}`+"\n", start+at, asn, path, code, release, fp, method)
	}
	emit(-3601, 1, "/team/old", 401, false, "", "GET")
	emit(-3600, 1, "/team/first", 404, false, "", "GET")
	emit(-1234, 1, "/team/first", 503, false, "", "GET")
	emit(-601, 1, "/team/last", 201, false, "", "POST")
	emit(-600, 1, "/team/recent", 200, false, "", "GET")
	emit(-620, 1, "/team/suppressed", 404, true, "", "GET")
	emit(-620, 1, "/team/other", 404, false, "fp", "GET")
	emit(-620, 1, "/teammate/other", 404, false, "", "GET")
	emit(-620, 2, "/team/other", 404, false, "", "GET")
	for i, p := range []string{"/team/", "/team/alpha", "/team/beta"} {
		emit(i, 1, p, []int{200, 200, 404}[i], false, "", "GET")
	}
	if err = f.Close(); err != nil {
		t.Fatal(err)
	}
	s, err := OpenWindow(dir, start+120, false, 120)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	gs, err := s.Groups(20, nil)
	if err != nil || len(gs) != 1 || gs[0].PriorN != 1 || gs[0].N != 3 || gs[0].Recurring {
		t.Fatal(gs, err)
	}
	ev, err := s.Evidence(gs[0].Key)
	want := FamilyHistory{Requests: 3, Routes: 2, Successes: 1, Failures: 2, FailedRoutes: 1, ErrorWindows: 2, Writes: 1}
	if err != nil || ev.Earlier == nil || *ev.Earlier != want {
		t.Fatal(ev.Earlier, err)
	}
}

func TestSparseFamilyNeedsSameTemplate(t *testing.T) {
	dir := t.TempDir()
	f, err := os.Create(filepath.Join(dir, "siblings.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	emit := func(at int, path string, code int) {
		fmt.Fprintf(f, `{"ts":%d,"host":"a","path":%q,"status":%d,"method":"GET"}`+"\n", 1000+at, path, code)
	}
	emit(-300, "/group/a", 404)
	emit(-40, "/group/a", 500)
	for i := 0; i < 50; i++ {
		emit(-60, "/group/a", 200)
	}
	emit(0, "/group/b", 404)
	emit(1, "/group/b", 200)
	if err = f.Close(); err != nil {
		t.Fatal(err)
	}
	s, err := OpenWindow(dir, 1120, false, 120)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	gs, err := s.Groups(20, nil)
	if err != nil || len(gs) != 0 {
		t.Fatal("a sibling inherited unrelated errors", gs, err)
	}
}

func TestEvidenceLimitsBreakTies(t *testing.T) {
	dir := t.TempDir()
	f, err := os.Create(filepath.Join(dir, "ties.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	for i := 23; i >= 0; i-- {
		fmt.Fprintf(f, `{"ts":12,"host":"site","ja4":"client","client_ip":"192.0.2.%d","method":"GET","path":"/docs/item%02d","status":%d}`+"\n", 100+i, i, 400+i)
	}
	if err = f.Close(); err != nil {
		t.Fatal(err)
	}
	s, err := OpenWindow(dir, 120, false, 120)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	gs, err := s.Groups(20, nil)
	if err != nil || len(gs) != 1 {
		t.Fatal(gs, err)
	}
	ev, err := s.Evidence(gs[0].Key)
	if err != nil || len(ev.Paths) != 20 || len(ev.Statuses) != 12 || len(ev.Peers) != 4 {
		t.Fatal(ev, err)
	}
	for i, p := range ev.Paths {
		if p.Path != fmt.Sprintf("/docs/item%02d", i) {
			t.Fatal("unstable path sample", ev.Paths)
		}
	}
	for i := range 12 {
		if ev.Statuses[400+i] != 1 {
			t.Fatal("unstable status sample", ev.Statuses)
		}
	}
	for i, p := range ev.Peers {
		if p.IP != fmt.Sprintf("192.0.2.%d", 100+i) {
			t.Fatal("unstable peer sample", ev.Peers)
		}
	}
}

func TestWriteSequenceChecksObjectAndTime(t *testing.T) {
	dir := t.TempDir()
	f, err := os.Create(filepath.Join(dir, "sequence.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	emit := func(host string, at int, path, method string, status int) {
		fmt.Fprintf(f, `{"ts":%d,"host":%q,"method":%q,"path":%q,"status":%d}`+"\n", 1000+at, host, method, path, status)
	}
	for _, host := range []string{"one", "multiple"} {
		emit(host, -600, "/docs/", "GET", 403)
		emit(host, -121, "/docs/21", "GET", 404)
		emit(host, -120, "/docs/21", "POST", 200)
		emit(host, -110, "/docs/22", "GET", 404)
		emit(host, 0, "/docs/", "GET", 200)
		emit(host, 2, "/docs/21", "POST", 200)
		emit(host, 2, "/docs/21", "PUT", 201)
		emit(host, 3, "/docs/21", "GET", 200)
		if host == "multiple" {
			emit(host, 4, "/docs/22", "PUT", 201)
		}
	}
	if err = f.Close(); err != nil {
		t.Fatal(err)
	}
	s, err := OpenWindow(dir, 1120, false, 120)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	gs, err := s.Groups(5, nil)
	if err != nil || len(gs) != 2 {
		t.Fatal(gs, err)
	}
	for _, g := range gs {
		x, err := s.WriteSequence(g.Key)
		if err != nil {
			t.Fatal(err)
		}
		if g.Host == "multiple" {
			if x != nil {
				t.Fatal("ambiguous path", x)
			}
			continue
		}
		if x == nil || x.Linked != 2 || x.Peak != 2 || x.PriorLinked != 1 || x.Current.Requests != 3 || x.Prior.ReadErrors != 1 || x.Times["first_parent_401_403"] != -600 || x.Times["first_failed_read"] != -121 {
			t.Fatal(x)
		}
	}
}
