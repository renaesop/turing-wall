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

func TestShapeTrainingInputs(t *testing.T) {
	row := `{"method":"GET","target":"/items?count=1","cookies":["locale=en-US"]}` + "\n"
	fit := strings.Repeat(row, 1000)
	calibration := strings.Repeat(strings.Replace(row, "count=1", "count=2", 1), 1000)
	var out bytes.Buffer
	if err := trainShapes(strings.NewReader(fit), strings.NewReader(calibration), &out, false); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(out.String(), "locale") || strings.Contains(out.String(), "en-US") {
		t.Fatal("stored cookie text")
	}
	p, err := requestprofile.Read(&out)
	if err != nil || p.Samples != 2000 || p.Shape == nil || p.Shape.CalibrationSamples != 1000 || p.Shape.CookieFit != 1000 {
		t.Fatal("unexpected samples", err)
	}
	if err := trainShapes(strings.NewReader(fit), strings.NewReader(calibration+`{"sensitive":true}`), &out, false); err == nil || strings.Contains(err.Error(), "sensitive") {
		t.Fatal("invalid trailing data accepted or echoed")
	}
	dir := t.TempDir()
	name := filepath.Join(dir, "train")
	if err := os.WriteFile(name, []byte(fit), 0600); err != nil {
		t.Fatal(err)
	}
	if err := runTraining(name, filepath.Join(dir, "out"), false, name, false); err == nil {
		t.Fatal("same input accepted as calibration")
	}
}

func TestHeaderTrainingOptIn(t *testing.T) {
	row := "{\"method\":\"GET\",\"target\":\"/web\",\"user_agent\":\"PrivateProduct/1.0 (Desktop)\",\"cookies\":[\"tag=private\"]}\n"
	input := strings.Repeat(row, 1000)
	var out bytes.Buffer
	if err := trainShapes(strings.NewReader(input), strings.NewReader(input), &out, false); err == nil || strings.Contains(err.Error(), "PrivateProduct") {
		t.Fatal("accepted or echoed header without opt-in")
	}
	if err := trainShapes(strings.NewReader(input), strings.NewReader(input), &out, true); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(out.String(), "PrivateProduct") || strings.Contains(out.String(), "private") {
		t.Fatal("saved raw headers")
	}
	if err := runTraining("unused", "unused", false, "", true); err == nil {
		t.Fatal("accepted header evidence with no calibration")
	}
}
