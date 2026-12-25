package main

import (
	"bytes"
	"os"
	"testing"
)

func TestInitialize(t *testing.T) {
	t.Chdir(t.TempDir())
	if err := os.WriteFile(".env.example", []byte("ADMIN_TOKEN=\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := initialize(); err != nil {
		t.Fatal(err)
	}
	first, err := os.ReadFile(".env")
	if err != nil || len(first) < 48 {
		t.Fatal("no credential")
	}
	if err := initialize(); err != nil {
		t.Fatal(err)
	}
	next, err := os.ReadFile(".env")
	if err != nil || !bytes.Equal(first, next) {
		t.Fatal("credential replaced")
	}
	info, err := os.Stat(".env")
	if err != nil || info.Mode().Perm()&0077 != 0 {
		t.Fatal("unexpected permissions")
	}
}
