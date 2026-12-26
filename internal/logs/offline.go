package logs

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/renaesop/turing-wall/internal/benchdata"
	"github.com/renaesop/turing-wall/internal/policy"
)

var checksums = func() map[string]string {
	sums := make(map[string]string)
	for _, f := range benchdata.Files() {
		name := filepath.Base(f.Path)
		if name != "anomalousTrafficTest.txt" {
			sums[name] = f.SHA256
		}
	}
	return sums
}()

var requestLine = regexp.MustCompile(`^(GET|POST|PUT) (.+) HTTP/1\.[01]$`)

func pathOnly(raw string) string {
	raw, _, _ = strings.Cut(raw, "?")
	raw, _, _ = strings.Cut(raw, "#")
	if strings.HasPrefix(raw, "http://") || strings.HasPrefix(raw, "https://") {
		if u, err := url.Parse(raw); err == nil {
			return u.EscapedPath()
		}
	}
	return raw
}

func split(path, expected string) ([]string, []string, []string, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, nil, nil, err
	}
	defer f.Close()
	h := sha256.New()
	scan := bufio.NewScanner(io.TeeReader(f, h))
	scan.Buffer(nil, 8<<20)
	csic := strings.HasPrefix(filepath.Base(path), "normal")
	valid := csic
	var methods, paths, templates []string
	for scan.Scan() {
		line := strings.TrimSpace(scan.Text())
		if !csic && strings.HasPrefix(line, "class:") {
			valid = line == "class: Valid"
			continue
		}
		if !valid {
			continue
		}
		m := requestLine.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		// The original request text uses ISO-8859-1.
		var b strings.Builder
		for _, ch := range []byte(m[2]) {
			b.WriteRune(rune(ch))
		}
		p := pathOnly(b.String())
		methods = append(methods, m[1])
		paths = append(paths, p)
		templates = append(templates, policy.Template(p))
		valid = csic
	}
	if err := scan.Err(); err != nil {
		return nil, nil, nil, err
	}
	if fmt.Sprintf("%x", h.Sum(nil)) != expected {
		return nil, nil, nil, errors.New("unexpected dataset revision")
	}
	return methods, paths, templates, nil
}

// NormalSplit returns only methods and paths, in original record order.
// Training and held-out records must never be pooled for warm-up.
func NormalSplit(root, name string) ([]string, []string, error) {
	sum, ok := checksums[name]
	if !ok {
		return nil, nil, errors.New("unknown normal split")
	}
	methods, paths, _, err := split(filepath.Join(root, name), sum)
	return methods, paths, err
}

func Benchmark(root, expr string) (map[string]any, error) {
	var test string
	var args []any
	if expr != "" {
		r, err := policy.Parse(expr, "", nil)
		if err != nil {
			return nil, err
		}
		test, args = r.SQL(true)
		if test == "" {
			return nil, errors.New("no comparable fields")
		}
	}
	db, err := sql.Open("duckdb", "?threads=2&memory_limit=768MB")
	if err != nil {
		return nil, err
	}
	defer db.Close()
	db.SetMaxOpenConns(1)
	out := map[string]any{}
	for name, sum := range checksums {
		methods, paths, templates, err := split(filepath.Join(root, name), sum)
		if err != nil {
			return nil, err
		}
		_, err = db.Exec("CREATE OR REPLACE TEMP TABLE normal AS SELECT unnest(?) AS method,unnest(?) AS path,unnest(?) AS path_template", methods, paths, templates)
		if err != nil {
			return nil, err
		}
		var n, unique, hits int
		if err = db.QueryRow("SELECT count(*),count(DISTINCT path) FROM normal").Scan(&n, &unique); err != nil {
			return nil, err
		}
		m := map[string]any{"normal": n, "unique_paths": unique, "sha256": sum, "full_rule_evaluable": false}
		if test != "" && n > 0 {
			if err = db.QueryRow("SELECT count(*) FROM normal WHERE "+test, args...).Scan(&hits); err != nil {
				return nil, err
			}
			m["projected_hits"] = hits
			m["projected_rate"] = float64(hits) / float64(n)
		}
		out[name] = m
	}
	return out, nil
}

type zeekRow struct {
	TS                     *float64 `json:"ts"`
	Status                 int      `json:"status_code"`
	IP                     string   `json:"id.orig_h"`
	URI, Host, Method, JA4 string
	ASN                    uint32
}

func Zeek(path string) (map[string]any, error) { return ZeekSample(path, 0) }

// ZeekSample optionally reads a byte prefix ending at the last complete line.
func ZeekSample(path string, limit int64) (map[string]any, error) {
	return ZeekWindow(path, limit, Window)
}

func ZeekWindow(path string, limit, seconds int64) (map[string]any, error) {
	width, err := WindowWidth(seconds)
	if err != nil {
		return nil, err
	}
	if limit < 0 {
		return nil, errors.New("byte limit must be nonnegative")
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	dir, err := os.MkdirTemp("", "tw-offline-")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(dir)
	out, err := os.Create(filepath.Join(dir, "http.jsonl"))
	if err != nil {
		return nil, err
	}
	defer out.Close()
	enc := json.NewEncoder(out)
	var input io.Reader = f
	if limit > 0 {
		input = io.LimitReader(f, limit)
	}
	sc := bufio.NewScanner(input)
	if limit > 0 {
		sc.Split(func(data []byte, atEOF bool) (int, []byte, error) {
			if atEOF && !bytes.Contains(data, []byte{'\n'}) {
				return len(data), nil, nil
			}
			return bufio.ScanLines(data, atEOF)
		})
	}
	mapping := policy.NewMapping()
	sc.Buffer(nil, 8<<20)
	n, skipped := 0, 0
	var first, last float64
	for sc.Scan() {
		var r zeekRow
		if json.Unmarshal(sc.Bytes(), &r) != nil || r.TS == nil || r.Status < 100 || r.Status > 599 || r.IP == "" || r.Host == "" || r.Method == "" || pathOnly(r.URI) == "" {
			skipped++
			continue
		}
		ts := *r.TS
		if n == 0 || ts < first {
			first = ts
		}
		if n == 0 || ts > last {
			last = ts
		}
		n++
		if err := enc.Encode(map[string]any{"ts": ts, "host": mapping.Alias("host", r.Host), "path": mapping.Path(pathOnly(r.URI)), "client_ip": mapping.Alias("ip", r.IP), "status": r.Status, "method": r.Method, "ja4": r.JA4, "asn": r.ASN}); err != nil {
			return nil, err
		}
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	if n == 0 {
		return nil, errors.New("no usable HTTP metadata")
	}
	if err := out.Close(); err != nil {
		return nil, err
	}
	windows := []map[string]int64{}
	for end := int64(first) + width; float64(end) <= last; end += width {
		s, err := OpenWindow(dir, end, false, width)
		if err != nil {
			return nil, err
		}
		groups, err := s.Groups(20, nil)
		if err != nil {
			s.Close()
			return nil, err
		}
		var count, missing int64
		err = s.db.QueryRow("SELECT count(*) FROM current_window").Scan(&count)
		s.Close()
		if err != nil {
			return nil, err
		}
		for _, g := range groups {
			if g.JA4 == "" {
				missing++
			}
		}
		windows = append(windows, map[string]int64{"end": end, "requests": count, "candidates": int64(len(groups)), "missing_ja4": missing})
	}
	return map[string]any{"usable": n, "skipped": skipped, "span_seconds": int64(last - first), "window_seconds": width, "full_windows": windows}, nil
}
