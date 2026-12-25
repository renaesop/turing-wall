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
