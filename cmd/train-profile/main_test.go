package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/renaesop/turing-wall/internal/requestprofile"
)

func TestTrain(t *testing.T) {
	row := `{"method":"GET","target":"/product?quantity=5"}` + "\n"
	var buf bytes.Buffer
	if err := train(strings.NewReader(strings.Repeat(row, 1000)), &buf, false); err != nil {
		t.Fatal(err)
	}
	p, err := requestprofile.Read(&buf)
	if err != nil {
		t.Fatal(err)
	}
	if p.Match(requestprofile.Input{Method: "GET", Target: "/product?quantity=ten"}) != "field_character_class" {
		t.Fatal("profile not applied")
	}
	for _, input := range []string{row, row + `{"token":"private"}`, `{} {}`} {
		if err := train(strings.NewReader(input), &buf, false); err == nil || strings.Contains(err.Error(), "private") {
			t.Fatal("bad input accepted or disclosed")
		}
	}
	dir := t.TempDir()
	src, dst := filepath.Join(dir, "in"), filepath.Join(dir, "profile")
	if err = os.WriteFile(src, []byte(strings.Repeat(row, 1000)), 0600); err != nil {
		t.Fatal(err)
	}
	if err = run(src, dst, false); err != nil {
		t.Fatal(err)
	}
	if run(src, dst, false) == nil {
		t.Fatal("overwrote existing file")
	}
	info, err := os.Stat(dst)
	if err != nil || info.Mode().Perm()&0077 != 0 {
		t.Fatal("profile must be private")
	}
}
