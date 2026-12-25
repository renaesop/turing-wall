package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/renaesop/turing-wall/internal/benchdata"
)

func TestSeparateSourcesAndPrivacy(t *testing.T) {
	dir := t.TempDir()
	create := func(name, data string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	a := `{"id":"r1","ts":"2026-12-06T18:46:01Z","method":"GET","host":"private.example","status":200,"url":"https://private.example/api/customer-name/103?test=confidential","exchange":{"req":{"Authorization":"confidential"}}}`
	b := `{"id":"r2","ts":"2026-12-06T18:46:02Z","method":"PROPFIND","host":"private.example:443","status":405,"url":"https://private.example/api/customer-name/500#confidential"}`
	z := `{"ts":123.25,"method":"GET","status_code":200,"host":"private.example","id.orig_h":"192.0.2.42","uri":"/api/customer-name/100?test=confidential"}`
	o := options{out: filepath.Join(dir, "new"), artex: create("raw", a+"\n"+a+"\n"+b+"\ninvalid\n"), zeek: create("http.log", z+"\n"+strings.Replace(z, "200", "0", 1))}
	if err := prepare(o); err != nil {
		t.Fatal(err)
	}
	if err := prepare(o); err == nil {
		t.Fatal("overwrote an existing directory")
	}
	for _, kind := range []string{"artex", "zeek"} {
		p := filepath.Join(o.out, kind, "records.jsonl")
		fi, err := os.Stat(p)
		if err != nil || fi.Mode().Perm()&0077 != 0 {
			t.Fatal("expected a private output file")
		}
		data, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		for _, word := range []string{"private.example", "192.0.2.", "customer-name", "confidential", "Authorization", "exchange", "ja4", "asn", "label"} {
			if bytes.Contains(data, []byte(word)) {
				t.Fatal("unexpected output field or raw value")
			}
		}
		var first event
		lines := bytes.Split(bytes.TrimSpace(data), []byte("\n"))
		if json.Unmarshal(lines[0], &first) != nil || !strings.HasPrefix(first.Path, "/api/seg_") || !strings.HasSuffix(first.Path, "/:id") {
			t.Fatal("path masking failed")
		}
		if kind == "artex" {
			var next event
			if len(lines) != 2 || json.Unmarshal(lines[1], &next) != nil || first.IP != "" || first.TS != 1796582761 || next.Method != "PROPFIND" || next.Path != first.Path || next.Host != first.Host {
				t.Fatal("recorder metadata changed")
			}
		} else if len(lines) != 1 || first.TS != 123.25 || !strings.HasPrefix(first.IP, "ip_") {
			t.Fatal("invalid Zeek metadata")
		}
	}
	bts, err := os.ReadFile(filepath.Join(o.out, "benchmark-manifest.json"))
	var entries []inventory
	if err != nil || json.Unmarshal(bts, &entries) != nil || len(entries) != 2 || entries[0].Records != 4 || entries[0].Written != 2 || entries[0].Skipped["duplicate_id"] != 1 || entries[0].Skipped["invalid_record"] != 1 || entries[1].Skipped["missing_or_invalid_status"] != 1 {
		t.Fatal("incorrect inventory")
	}
}

func TestLocalWAFIntegrity(t *testing.T) {
	dir := t.TempDir()
	out := filepath.Join(dir, "work")
	data := []byte("GET / HTTP/1.1\n\n\nPOST / HTTP/1.1\n\n\n")
	f := benchdata.File{Path: "test.txt", Size: int64(len(data)), SHA256: fmt.Sprintf("%x", sha256.Sum256(data))}
	if err := os.WriteFile(filepath.Join(dir, f.Path), data, 0600); err != nil {
		t.Fatal(err)
	}
	inv, err := stageWAF(options{local: dir, out: out}, f)
	if err != nil || inv.Records != 2 || inv.SHA256 != f.SHA256 {
		t.Fatal("valid local file rejected")
	}
	f.SHA256 = strings.Repeat("0", 64)
	if _, err = stageWAF(options{local: dir, out: filepath.Join(dir, "corrupt")}, f); err == nil {
		t.Fatal("checksum mismatch accepted")
	}
	if len(benchdata.Files()) != 5 {
		t.Fatal("expected five splits")
	}
}

func TestNoPartialOrConflictingOutputs(t *testing.T) {
	dir := t.TempDir()
	out := filepath.Join(dir, "new")
	for _, o := range []options{{out: out}, {out: out, local: dir, fetch: true}, {out: out, local: dir}, {out: out, artex: filepath.Join(dir, "absent")}} {
		if prepare(o) == nil {
			t.Fatal("expected error")
		}
		if _, err := os.Lstat(out); !os.IsNotExist(err) {
			t.Fatal("partial output retained")
		}
	}
}
