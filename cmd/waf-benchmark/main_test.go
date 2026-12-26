package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSplitLabelsAndHeaders(t *testing.T) {
	const first = "GET http://shop.example/items?id=1 HTTP/1.1\r\nHost: shop.example\r\nX-Extra: abc\r\n\r\n"
	const second = "POST /order HTTP/1.1\nContent-Type: application/x-www-form-urlencoded\n\nitem=92\n"
	rows, err := parseSplit(strings.NewReader(first+second), "normalTrafficTest.txt")
	if err != nil || len(rows) != 2 {
		t.Fatal(err)
	}
	if rows[0].target != "/items?id=1" || rows[0].headers.Get("X-Extra") != "abc" || rows[0].uniform().Get("X-Extra") != "" || rows[1].input().Form != "item=92" {
		t.Fatal("projection changed the request")
	}
	xml := "Start - Id: 1\nclass: Valid\n" + first + "null\nEnd - Id: 1\nStart - Id: 2\nclass: Anomaly\n" + second + "End - Id: 2\n"
	rows, err = parseSplit(strings.NewReader(xml), "xml_test.txt")
	if err != nil || len(rows) != 2 || rows[0].body != "" || rows[1].label != "Anomaly" {
		t.Fatal(err)
	}
	if _, err = build(rows, "utf-8", "0", false); err == nil {
		t.Fatal("training accepted an anomaly")
	}
	if _, err = parseSplit(strings.NewReader(strings.Split(xml, "End - Id: 2")[0]), "xml_test.txt"); err == nil {
		t.Fatal("truncated split accepted")
	}
}
func TestPinnedInputAndAccounting(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "xml_train.txt"), []byte("unverified"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := readSplit(dir, "xml_train.txt"); err == nil {
		t.Fatal("unpinned input accepted")
	}
	r := report{}
	for _, id := range []int{10008, 123, 0, 0} {
		r.add("source", "Valid", id)
	}
	got := r["source"]["Valid"]
	if got.Total != 4 || got.Base != 1 || got.Added != 1 || got.Blocked != 2 || got.Rate != .5 {
		t.Fatal("incorrect denominator or double counting")
	}
}

func TestClientEncodingAndAdmission(t *testing.T) {
	for _, tc := range []struct {
		target, encoded string
		ok              bool
	}{
		{"/items?x=hello%20world", "/items?x=hello%20world", true},
		{"/a%2fb?q=a+b&n=2", "/a%2fb?q=a+b&n=2", true},
		{"/items?x=hello world", "/items?x=hello%20world", false},
		{"/50%/items?x=%20%", "/50%25/items?x=%20%25", false},
	} {
		r := record{method: "GET", target: tc.target, proto: "HTTP/1.1"}
		if r.admitted() != tc.ok || serialized(r.target) != tc.encoded || serialized(tc.encoded) != tc.encoded {
			t.Fatal(tc)
		}
	}
	r := report{}
	r.record("Valid", 10008, 200009, 0, false)
	r.record("Valid", 0, 0, 0, true)
	r.record("Valid", 0, 10008, 10008, true)
	u := r["uniform"]["Valid"]
	if u.Total != 3 || u.Blocked != 2 || u.Rules[10008] != 1 || u.HTTP.Rejected != 1 || u.HTTP.Accepted != 2 || *u.HTTP.Rate != 0.5 || r["encoded"]["Valid"].Total != 3 {
		t.Fatal(u)
	}
}
