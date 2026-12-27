package requestprofile

import (
	"encoding/json"
	"errors"
	"iter"
	"strings"
	"testing"
)

func normalShapes(n int, cookies ...string) iter.Seq2[Input, []string] {
	return func(yield func(Input, []string) bool) {
		for range n {
			if !yield(Input{Method: "GET", Target: "/items?page=1"}, cookies) {
				return
			}
		}
	}
}

func TestShapeCalibration(t *testing.T) {
	// For 1,000 scores the 993rd order statistic is the cutoff.
	scores := make([]ShapeScore, 1000)
	for i := range scores {
		scores[i].Unseen = 999 - i
	}
	if got := shapeCutoff(scores); got.Unseen != 992 {
		t.Fatal(got)
	}
	if _, err := FitShapes(normalShapes(999), normalShapes(1000)); err == nil {
		t.Fatal("accepted sparse fit")
	}
	if _, err := FitShapes(normalShapes(1000), normalShapes(999)); err == nil {
		t.Fatal("accepted sparse calibration")
	}
	const data = "private=!@#$^*()[]{}"
	m, err := FitShapes(normalShapes(1000), normalShapes(1000, data))
	if err != nil {
		t.Fatal(err)
	}
	x := Input{Method: "GET", Target: "/items?page=2"}
	f, err := m.Inspect(x, []string{data})
	if err != nil || f.Alert || f.Score != m.Cutoff() || f.Score.Unseen <= 5 || f.Reason != "cookie_value" {
		t.Fatal("calibration mutated the fit or flagged a tie", f, err)
	}
	f, err = m.Inspect(x, []string{data + "?!"})
	if err != nil || !f.Alert {
		t.Fatal("missed a larger deviation", f, err)
	}
}

func TestShapeIsolation(t *testing.T) {
	m, err := FitShapes(normalShapes(1000), normalShapes(1000))
	if err != nil {
		t.Fatal(err)
	}
	if m.Cutoff().Unseen != 5 {
		t.Fatal("missing single-byte change floor")
	}
	x := Input{Method: "GET", Target: "/items?page=2"}
	for _, cookies := range [][]string{
		nil, {"locale=en-US; version=2026.12", "id=A00B0+/zABYZ0=="},
		{"a=!@#$%; b=^*()[]; c={}[]()"},
	} {
		if f, err := m.Inspect(x, cookies); err != nil || f.Alert {
			t.Fatal("unrelated fields combined", f, err)
		}
	}
	const cookie = "private=!@#$^*()[]{}"
	for range 2 {
		f, err := m.Inspect(x, []string{cookie})
		if err != nil || !f.Alert || f.Reason != "cookie_value" {
			t.Fatal(f, err)
		}
		b, _ := json.Marshal(f)
		if strings.Contains(string(b), "private") || strings.Contains(string(b), "!@#") {
			t.Fatal("sensitive evidence in finding")
		}
	}
	x.Target = "/items?page=2&optional=en"
	if f, err := m.Inspect(x, nil); err != nil || f.Alert {
		t.Fatal("new optional field alone", f, err)
	}
	x.Target = "/items?page=blue"
	if f, err := m.Inspect(x, nil); err != nil || !f.Alert || !f.Score.Contract || f.Reason != "field_character_class" {
		t.Fatal(f, err)
	}
	if _, err := m.Inspect(x, []string{strings.Repeat("a", maxBytes+1)}); !errors.Is(err, ErrShapeInput) {
		t.Fatal(err)
	}
	if _, err := m.Inspect(Input{}, nil); !errors.Is(err, ErrShapeInput) {
		t.Fatal(err)
	}
}
