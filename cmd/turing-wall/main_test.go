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
	t.Setenv("ANALYSIS_WINDOW_SECONDS", "300")
	if err := os.WriteFile(".env", []byte("ADMIN_TOKEN=from-file\n"), 0600); err != nil {
		t.Fatal(err)
	}
	c, err := config()
	if err != nil || c.Token != "from-environment" || c.WindowSeconds != 300 || c.Days != 14 || !c.Sampling || len(c.Scripts) != 2 || c.Scripts[1] != "second" {
		t.Fatal("configuration mismatch")
	}
	t.Setenv("TOP_N", "invalid")
	if _, err = config(); err == nil {
		t.Fatal("invalid limit accepted")
	}
}

func TestTimelineRequiresExplicitInputs(t *testing.T) {
	t.Chdir(t.TempDir())
	original := os.Args
	defer func() { os.Args = original }()
	t.Setenv("LLM_BASE_URL", "")
	t.Setenv("LLM_MODEL", "")
	for _, args := range [][]string{
		{"--trace", "recording", "--normal", "normal"},
		{"--holdout", "actual"},
		{"--holdout", "actual", "--start", "61"},
		{"--holdout", "actual", "--start", "120", "--normal", "normal", "--site", "test", "--trace", "recording"},
		{"--trace", "recording", "--normal", "normal", "--site", "site", "--window-seconds", "11"},
		{"--trace", "recording", "--normal", "normal", "--site", "site", "--with-model"},
	} {
		os.Args = append([]string{"turing-wall", "timeline"}, args...)
		if err := run(); err == nil || os.IsNotExist(err) {
			t.Fatal("arguments not checked before reading files")
		}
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
