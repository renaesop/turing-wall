// Command prepare-benchmarks stages verified WAF splits and redacted HTTP metadata.
// It never sends a recorded request or contacts a model.
package main

import (
	"bufio"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/renaesop/turing-wall/internal/benchdata"
	"github.com/renaesop/turing-wall/internal/policy"
)

const mirror = "https://raw.githubusercontent.com/msudol/Web-Application-Attack-Datasets/" + benchdata.Revision + "/"
const recorderSum = "f7465c98121dfb98b8fc0d8456f3207a8ab502fded8e3740c5def44861f81221"

type options struct {
	out, local, artex, zeek string
	fetch                   bool
}

type inventory struct {
	Source  string         `json:"source"`
	SHA256  string         `json:"sha256"`
	Records int            `json:"records"`
	Written int            `json:"written"`
	Skipped map[string]int `json:"skipped,omitempty"`
}

func main() {
	var o options
	flag.StringVar(&o.out, "out", "", "new private output directory")
	flag.StringVar(&o.local, "waf-dir", "", "local directory containing the five benchmark files")
	flag.BoolVar(&o.fetch, "fetch-waf", false, "download the five pinned CSIC and ECML/PKDD splits")
	flag.StringVar(&o.artex, "artex", "", "authorized local ARTEX HTTP recorder export (JSONL)")
	flag.StringVar(&o.zeek, "zeek", "", "one local Zeek HTTP log (JSONL)")
	flag.Parse()
	if flag.NArg() != 0 {
		flag.Usage()
		os.Exit(2)
	}
	if err := prepare(o); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func prepare(o options) error {
	if o.out == "" || o.local != "" && o.fetch || (!o.fetch && o.local == "" && o.artex == "" && o.zeek == "") {
		return errors.New("specify -out and one or more sources; -fetch-waf and -waf-dir are mutually exclusive")
	}
	if err := os.Mkdir(o.out, 0700); err != nil {
		return err
	}
	complete := false
	defer func() {
		if !complete {
			os.RemoveAll(o.out)
		}
	}()
	var manifest []inventory
	if o.fetch || o.local != "" {
		for _, f := range benchdata.Files() {
			info, err := stageWAF(o, f)
			if err != nil {
				return fmt.Errorf("%s: %w", filepath.Base(f.Path), err)
			}
			manifest = append(manifest, info)
		}
	}
	for _, src := range []struct{ kind, path string }{{"artex", o.artex}, {"zeek", o.zeek}} {
		if src.path == "" {
			continue
		}
		info, err := stageLog(o.out, src.kind, src.path)
		if err != nil {
			return fmt.Errorf("%s: %w", src.kind, err)
		}
		manifest = append(manifest, info)
	}
	b, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		return err
	}
	if err = os.WriteFile(filepath.Join(o.out, "benchmark-manifest.json"), append(b, '\n'), 0600); err != nil {
		return err
	}
	complete = true
	for _, m := range manifest {
		fmt.Printf("%s: %d/%d records staged\n", m.Source, m.Written, m.Records)
	}
	return nil
}

func output(root, folder, name string) (*os.File, error) {
	dir := filepath.Join(root, folder)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return nil, err
	}
	return os.OpenFile(filepath.Join(dir, name), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
}

func stageWAF(o options, f benchdata.File) (inventory, error) {
	name := filepath.Base(f.Path)
	inv := inventory{Source: mirror + f.Path}
	var r io.Reader
	if o.fetch {
		c := http.Client{Timeout: 3 * time.Minute, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
		resp, err := c.Get(mirror + f.Path)
		if err != nil {
			return inv, err
		}
		defer resp.Body.Close()
		if resp.StatusCode != 200 {
			return inv, fmt.Errorf("download returned HTTP %d", resp.StatusCode)
		}
		r = resp.Body
	} else {
		file, err := os.Open(filepath.Join(o.local, name))
		if errors.Is(err, os.ErrNotExist) {
			file, err = os.Open(filepath.Join(o.local, filepath.FromSlash(f.Path)))
		}
		if err != nil {
			return inv, err
		}
		defer file.Close()
		r = file
	}
	w, err := output(o.out, "waf", name)
	if err != nil {
		return inv, err
	}
	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(w, h), io.LimitReader(r, f.Size+1))
	if err = errors.Join(err, w.Close()); err != nil {
		return inv, err
	}
	inv.SHA256 = fmt.Sprintf("%x", h.Sum(nil))
	if n != f.Size || inv.SHA256 != f.SHA256 {
		return inv, errors.New("benchmark size or SHA-256 mismatch")
	}
	in, err := os.Open(w.Name())
	if err != nil {
		return inv, err
	}
	defer in.Close()
	sc := bufio.NewScanner(in)
	sc.Buffer(nil, 8<<20)
	for sc.Scan() {
		line := sc.Text()
		if strings.HasPrefix(name, "xml_") {
			if strings.HasPrefix(line, "class: ") {
				inv.Records++
			}
		} else if strings.HasSuffix(line, " HTTP/1.1") && (strings.HasPrefix(line, "GET ") || strings.HasPrefix(line, "POST ") || strings.HasPrefix(line, "PUT ")) {
			inv.Records++
		}
	}
	inv.Written = inv.Records
	return inv, sc.Err()
}

type event struct {
	TS     float64 `json:"ts"`
	Host   string  `json:"host"`
	Method string  `json:"method"`
	Path   string  `json:"path"`
	Status int     `json:"status"`
	IP     string  `json:"client_ip,omitempty"`
}

var httpMethod = regexp.MustCompile("^[A-Z]{1,24}$")

func normalize(kind string, line []byte, m *policy.Mapping, ids map[string]bool) (event, string) {
	var e event
	var target, id string
	if kind == "artex" {
		var x struct {
			ID, Host, Method, URL string
			TS                    time.Time
			Status                int
		}
		if json.Unmarshal(line, &x) != nil || x.TS.IsZero() {
			return e, "invalid_record"
		}
		e.TS = float64(x.TS.Unix()) + float64(x.TS.Nanosecond())/1e9
		e.Host, e.Method, e.Status, target = x.Host, x.Method, x.Status, x.URL
		id = x.ID
		if id != "" && ids[id] {
			return e, "duplicate_id"
		}
	} else {
		var x struct {
			TS                float64
			Host, Method, URI string
			IP                string `json:"id.orig_h"`
			Status            int    `json:"status_code"`
		}
		if json.Unmarshal(line, &x) != nil {
			return e, "invalid_record"
		}
		e.TS, e.Host, e.Method, e.Status, target = x.TS, x.Host, x.Method, x.Status, x.URI
		if x.IP == "" {
			return e, "missing_client"
		}
		e.IP = m.Alias("ip", x.IP)
	}
	if e.Status < 100 || e.Status > 599 {
		return e, "missing_or_invalid_status"
	}
	if e.TS <= 0 || e.Host == "" || !httpMethod.MatchString(e.Method) {
		return e, "missing_or_invalid_metadata"
	}
	target, _, _ = strings.Cut(target, "?")
	target, _, _ = strings.Cut(target, "#")
	if !strings.HasPrefix(target, "/") {
		// Preserve the recorded path bytes, including malformed percent
		// escapes. Never interpret the address as a network destination.
		scheme, rest, ok := strings.Cut(target, "://")
		authority, path, _ := strings.Cut(rest, "/")
		if !ok || authority == "" || (scheme != "http" && scheme != "https") {
			return e, "invalid_target"
		}
		target = "/" + path
	}
	host := strings.ToLower(e.Host)
	host = strings.TrimSuffix(strings.TrimSuffix(host, ":443"), ":80")
	e.Host = m.Alias("host", host)
	e.Path = m.Path(target)
	if id != "" {
		ids[id] = true
	}
	return e, ""
}

func stageLog(root, kind, path string) (inventory, error) {
	inv := inventory{Source: kind, Skipped: map[string]int{}}
	f, err := os.Open(path)
	if err != nil {
		return inv, err
	}
	defer f.Close()
	w, err := output(root, kind, "records.jsonl")
	if err != nil {
		return inv, err
	}
	inv, err = convert(f, w, inv)
	return inv, errors.Join(err, w.Close())
}

func convert(f io.Reader, w io.Writer, inv inventory) (inventory, error) {
	h := sha256.New()
	sc := bufio.NewScanner(io.TeeReader(f, h))
	sc.Buffer(nil, 64<<20)
	enc := json.NewEncoder(w)
	m := policy.NewMapping()
	ids := map[string]bool{}
	for sc.Scan() {
		inv.Records++
		e, reason := normalize(inv.Source, sc.Bytes(), m, ids)
		if reason != "" {
			inv.Skipped[reason]++
			continue
		}
		if err := enc.Encode(e); err != nil {
			return inv, err
		}
		inv.Written++
	}
	if err := sc.Err(); err != nil {
		return inv, err
	}
	if inv.Written == 0 {
		return inv, errors.New("no usable metadata")
	}
	inv.SHA256 = fmt.Sprintf("%x", h.Sum(nil))
	if inv.Source == "artex" && inv.SHA256 == recorderSum {
		inv.Source = "AIR-DS-2026-001 v1.1.0 / ARTEX HTTP recorder"
	}
	return inv, nil
}
