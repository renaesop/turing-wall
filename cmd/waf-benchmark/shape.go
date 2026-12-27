package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"iter"

	"github.com/renaesop/turing-wall/internal/benchdata"
	"github.com/renaesop/turing-wall/internal/requestprofile"
)

// Run the same fixed detector with and without Cookie values.
// Labels are available only to the training guard and the result counter.
type shapeCounts struct {
	Total       int            `json:"total"`
	Unsupported int            `json:"unsupported"`
	Alerts      int            `json:"alerts"`
	Rate        float64        `json:"alert_fraction"`
	Reasons     map[string]int `json:"reasons,omitempty"`
}

type shapeClasses map[string]*shapeCounts

type shapeResult struct {
	Cutoff  requestprofile.ShapeScore `json:"cutoff"`
	Classes shapeClasses              `json:"classes"`
	Novel   shapeClasses              `json:"unique_new_inputs"`
}

func (r shapeClasses) record(label string, f requestprofile.ShapeFinding, unsupported bool) {
	r.add(label, f, unsupported)
	if label != "Valid" {
		r.add("all_anomalies", f, unsupported)
	}
}

func (r shapeClasses) add(label string, f requestprofile.ShapeFinding, unsupported bool) {
	c := r[label]
	if c == nil {
		c = &shapeCounts{Reasons: map[string]int{}}
		r[label] = c
	}
	c.Total++
	if unsupported {
		c.Unsupported++
	} else if f.Alert {
		c.Alerts++
		c.Reasons[f.Reason]++
	}
	c.Rate = float64(c.Alerts) / float64(c.Total)
}

type shapeFold struct {
	CalibrationPart int         `json:"calibration_part"`
	Fit             int         `json:"fit"`
	Calibration     int         `json:"calibration"`
	Request         shapeResult `json:"target_and_form"`
	Cookies         shapeResult `json:"with_cookies"`
}

func shapeInputs(parts [][]record, cookies bool) iter.Seq2[requestprofile.Input, []string] {
	return func(yield func(requestprofile.Input, []string) bool) {
		for _, rows := range parts {
			for _, r := range rows {
				var h []string
				if cookies {
					h = r.headers.Values("Cookie")
				}
				if !yield(r.input(), h) {
					return
				}
			}
		}
	}
}

func shapeStudy(train, test []record) ([]shapeFold, error) {
	// Ignore cookies for the overlap check so that rotating session IDs
	// cannot make an otherwise repeated request appear independent.
	seen := make(map[requestprofile.Input]bool)
	for _, r := range train {
		if r.label != "Valid" {
			return nil, errors.New("non-normal record in shape training split")
		}
		seen[r.input()] = true
	}
	novel := make([]bool, len(test))
	for i, r := range test {
		x := r.input()
		novel[i] = !seen[x]
		seen[x] = true
	}
	// The final fifth is the primary calibration set. Rotate it through
	// the other four blocks as sensitivity checks on the same test rows.
	const parts = 5
	var results []shapeFold
	for part := parts; part > 0; part-- {
		from, to := (part-1)*len(train)/parts, part*len(train)/parts
		fold := shapeFold{CalibrationPart: part, Fit: len(train) - (to - from), Calibration: to - from}
		for _, cookies := range []bool{false, true} {
			fit := shapeInputs([][]record{train[:from], train[to:]}, cookies)
			cal := shapeInputs([][]record{train[from:to]}, cookies)
			model, err := requestprofile.FitShapes(fit, cal)
			if err != nil {
				return nil, err
			}
			result := shapeResult{Cutoff: model.Cutoff(), Classes: shapeClasses{}, Novel: shapeClasses{}}
			for i, row := range test {
				var h []string
				if cookies {
					h = row.headers.Values("Cookie")
				}
				f, err := model.Inspect(row.input(), h)
				unsupported := errors.Is(err, requestprofile.ErrShapeInput)
				if err != nil && !unsupported {
					return nil, fmt.Errorf("test record %d: %w", i+1, err)
				}
				result.Classes.record(row.label, f, unsupported)
				if novel[i] {
					result.Novel.record(row.label, f, unsupported)
				}
			}
			if cookies {
				fold.Cookies = result
			} else {
				fold.Request = result
			}
		}
		results = append(results, fold)
	}
	return results, nil
}

func runShapes(root, which string, w io.Writer) error {
	if _, ok := datasets[which]; root == "" || (!ok && which != "all") {
		return errors.New("invalid benchmark directory or selection")
	}
	reports := map[string][]shapeFold{}
	for _, name := range []string{"csic", "ecml"} {
		if which != "all" && which != name {
			continue
		}
		ds := datasets[name]
		train, err := readSplit(root, ds.train)
		if err != nil {
			return err
		}
		var test []record
		for _, file := range ds.tests {
			rows, err := readSplit(root, file)
			if err != nil {
				return err
			}
			test = append(test, rows...)
		}
		reports[name], err = shapeStudy(train, test)
		if err != nil {
			return err
		}
	}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(map[string]any{"revision": benchdata.Revision, "shape_alerts": reports})
}
