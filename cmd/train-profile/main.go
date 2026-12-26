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

func run(input, output string, precision bool) error {
	if input == "" || output == "" {
		return errors.New("use -input trusted.jsonl -out site.profile")
	}
	src, err := os.Open(input)
	if err != nil {
		return err
	}
	defer src.Close()
	var buf bytes.Buffer
	if err := train(src, &buf, precision); err != nil {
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
	precision := flag.Bool("precision", false, "calibrate recurring CRS captures using the pinned ruleset")
	flag.Parse()
	if flag.NArg() != 0 {
		flag.Usage()
		os.Exit(2)
	}
	if err := run(*input, *output, *precision); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
