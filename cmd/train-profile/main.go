// Command train-profile builds a local request profile from trusted normal JSONL.
package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"iter"
	"os"

	"github.com/renaesop/turing-wall/internal/requestprofile"
)

func train(input io.Reader, output io.Writer, precision bool) error {
	trainer, err := requestprofile.NewTrainer(precision)
	if err != nil {
		return err
	}
	line := 0
	sc := bufio.NewScanner(input)
	sc.Buffer(nil, 512<<10)
	for sc.Scan() {
		line++
		var record requestprofile.Input
		dec := json.NewDecoder(bytes.NewReader(sc.Bytes()))
		dec.DisallowUnknownFields()
		if dec.Decode(&record) != nil || dec.Decode(new(any)) != io.EOF || trainer.Observe(record) != nil {
			return fmt.Errorf("invalid request at line %d", line)
		}
	}
	if err := sc.Err(); err != nil {
		return err
	}
	p, err := trainer.Finish()
	if err != nil {
		return err
	}
	return p.Write(output)
}

// A second file keeps the calibration population separate from fitting.
// Read one line at a time and never include its contents in error messages.
func trainShapes(fit, calibration io.Reader, output io.Writer) error {
	var scanErr error
	stream := func(src io.Reader, name string) iter.Seq2[requestprofile.Input, []string] {
		return func(yield func(requestprofile.Input, []string) bool) {
			sc := bufio.NewScanner(src)
			sc.Buffer(nil, 512<<10)
			for line := 1; scanErr == nil && sc.Scan(); line++ {
				var row struct {
					requestprofile.Input
					Cookies []string `json:"cookies,omitempty"`
				}
				dec := json.NewDecoder(bytes.NewReader(sc.Bytes()))
				dec.DisallowUnknownFields()
				if dec.Decode(&row) != nil || dec.Decode(new(any)) != io.EOF {
					scanErr = fmt.Errorf("invalid %s request at line %d", name, line)
					return
				}
				if !yield(row.Input, row.Cookies) {
					return
				}
			}
			if sc.Err() != nil {
				scanErr = fmt.Errorf("cannot read %s requests", name)
			}
		}
	}
	p, err := requestprofile.FitGatewayShapes(stream(fit, "training"), stream(calibration, "calibration"))
	if scanErr != nil {
		return scanErr
	}
	if err != nil {
		return err
	}
	return p.Write(output)
}

func run(input, output string, precision bool) error {
	return runTraining(input, output, precision, "")
}

func runTraining(input, output string, precision bool, calibration string) error {
	if input == "" || output == "" {
		return errors.New("use -input trusted.jsonl -out site.profile")
	}
	src, err := os.Open(input)
	if err != nil {
		return err
	}
	defer src.Close()
	var buf bytes.Buffer
	if calibration != "" {
		if precision {
			return errors.New("-shape-calibration already includes precision training")
		}
		cal, err := os.Open(calibration)
		if err != nil {
			return err
		}
		defer cal.Close()
		a, e := src.Stat()
		b, f := cal.Stat()
		if e != nil || f != nil || os.SameFile(a, b) {
			return errors.New("use separate normal training and calibration files")
		}
		if err = trainShapes(src, cal, &buf); err != nil {
			return err
		}
	} else if err := train(src, &buf, precision); err != nil {
		return err
	}
	dst, err := os.OpenFile(output, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	_, err = buf.WriteTo(dst)
	return errors.Join(err, dst.Close())
}

func main() {
	input := flag.String("input", "", "trusted normal requests from one site (JSONL)")
	output := flag.String("out", "", "new private output file")
	calibration := flag.String("shape-calibration", "", "separate normal JSONL for a gateway shape profile")
	precision := flag.Bool("precision", false, "calibrate recurring CRS captures using the pinned ruleset")
	flag.Parse()
	if flag.NArg() != 0 {
		flag.Usage()
		os.Exit(2)
	}
	if err := runTraining(*input, *output, *precision, *calibration); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
