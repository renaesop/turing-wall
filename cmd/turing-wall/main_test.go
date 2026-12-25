package main

import (
	"os"
	"testing"
)

func TestConfiguration(t *testing.T) {
	t.Chdir(t.TempDir())
	t.Setenv("ADMIN_TOKEN", "from-environment")
	t.Setenv("SHADOW_DAYS", "14")
	t.Setenv("SCRIPT_JA4", " first, , second ")
	t.Setenv("SAMPLING_ENABLED", "true")
	if err := os.WriteFile(".env", []byte("ADMIN_TOKEN=from-file\n"), 0600); err != nil {
		t.Fatal(err)
	}
	c, err := config()
	if err != nil || c.Token != "from-environment" || c.Days != 14 || !c.Sampling || len(c.Scripts) != 2 || c.Scripts[1] != "second" {
		t.Fatal("configuration mismatch")
	}
	t.Setenv("TOP_N", "invalid")
	if _, err = config(); err == nil {
		t.Fatal("invalid limit accepted")
	}
}

func TestModelRequiresExplicitSelection(t *testing.T) {
	t.Chdir(t.TempDir())
	t.Setenv("LLM_BASE_URL", "https://review.example/v1")
	t.Setenv("LLM_MODEL", "")
	if _, err := config(); err == nil {
		t.Fatal("missing model selection")
	}
	t.Setenv("LLM_MODEL", "fixture")
	c, err := config()
	if err != nil || c.Model != "fixture" {
		t.Fatal(err)
	}
}
