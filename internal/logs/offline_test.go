package logs

import (
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestZeek(t *testing.T) {
	path := filepath.Join(t.TempDir(), "http.log")
	var b strings.Builder
	b.WriteString("invalid\n")
	for i := 1; i <= 602; i++ {
		fmt.Fprintf(&b, `{"ts":%d,"host":"web.test","uri":"/a?secret=1","status_code":401,"method":"GET","id.orig_h":"192.0.2.1"}`+"\n", i)
	}
	if err := os.WriteFile(path, []byte(b.String()), 0600); err != nil {
		t.Fatal(err)
	}
	res, err := Zeek(path)
	if err != nil {
		t.Fatal(err)
	}
	short, err := ZeekWindow(path, 0, 120)
	if err != nil {
		t.Fatal(err)
	}
	if got := short["full_windows"].([]map[string]int64); len(got) != 5 || got[4]["requests"] != 120 || got[4]["end"] != 601 {
		t.Fatal(short)
	}
	windows := res["full_windows"].([]map[string]int64)
	if len(windows) != 1 || windows[0]["missing_ja4"] != 1 || windows[0]["requests"] != 600 || res["skipped"] != 1 {
		t.Fatal(res)
	}
}

func TestOfflineProjection(t *testing.T) {
	dir := t.TempDir()
	data := []byte("class: Invalid\nGET /skip.jsp HTTP/1.1\nclass: Valid\nGET /page.jsp?query=x HTTP/1.1\nclass: Valid\nPOST /ok HTTP/1.1\n")
	old := checksums
	defer func() { checksums = old }()
	checksums = map[string]string{"xml_test.txt": fmt.Sprintf("%x", sha256.Sum256(data))}
	if err := os.WriteFile(filepath.Join(dir, "xml_test.txt"), data, 0600); err != nil {
		t.Fatal(err)
	}
	metrics, err := Benchmark(dir, `asn==64512 && path.contains(".jsp")`)
	if err != nil {
		t.Fatal(err)
	}
	if metrics["xml_test.txt"].(map[string]any)["projected_rate"] != 0.5 {
		t.Fatal(metrics)
	}
	checksums["xml_test.txt"] = "bad"
	if _, err = Benchmark(dir, ""); err == nil {
		t.Fatal("wrong checksum accepted")
	}
}

func TestZeekByteBoundary(t *testing.T) {
	path := filepath.Join(t.TempDir(), "traffic.log")
	line := `{"ts":1,"host":"site","uri":"/a","status_code":200,"method":"GET","id.orig_h":"192.0.2.1"}`
	if err := os.WriteFile(path, []byte(line+"\n"+line+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	v, err := ZeekSample(path, int64(len(line)*2+1))
	if err != nil || v["usable"] != 1 || v["skipped"] != 0 {
		t.Fatal(v, err)
	}
}
func TestLabeled(t *testing.T) {
	path := filepath.Join(t.TempDir(), "traffic.jsonl")
	data := `{"host":"one.example","label":"benign","path":"/api","asn":64512}
{"host":"one.example","label":"benign","path":"/?x=/api","asn":64512}
{"host":"one.example","label":"artex","path":"/api"}
{"host":"two.example","label":"scanner","path":"/api","asn":64512}
{"host":"two.example","label":"scanner","path":"/api","asn":0}
`
	if err := os.WriteFile(path, []byte(data), 0600); err != nil {
		t.Fatal(err)
	}
	v, err := Labeled(path, `asn==64512 && path.contains("api")`)
	if err != nil {
		t.Fatal(err)
	}
	rows := v["by_site_and_label"].([]ClassResult)
	if len(rows) != 3 || rows[0].Rate != nil || rows[0].Missing != 1 || rows[1].Hits != 1 || *rows[1].Rate != 0.5 || rows[2].Comparable != 1 || rows[2].Missing != 1 || *rows[2].Rate != 1 || rows[0].Site == rows[2].Site {
		t.Fatal(rows)
	}
}
func TestStrictReplayThresholds(t *testing.T) {
	for _, tc := range []struct {
		history, cluster, fp, tp int64
		pass                     bool
	}{
		{0, 100, 0, 100, false}, {100, 0, 0, 0, false}, {10000, 100, 1, 71, false}, {10001, 100, 1, 70, false}, {10001, 100, 1, 71, true}, {10001, 100, 1, 101, false},
	} {
		v := Replay{History: tc.history, Cluster: tc.cluster, FP: tc.fp, TP: tc.tp}
		if v.Qualifies() != tc.pass {
			t.Fatal(v)
		}
	}
}
