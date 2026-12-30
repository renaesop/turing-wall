package main

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/renaesop/turing-wall/internal/benchdata"
	"github.com/renaesop/turing-wall/internal/requestprofile"
)

type record struct {
	method, target, proto, body string
	headers                     http.Header
	label                       string
}

func readSplit(dir, name string) ([]record, error) {
	for _, file := range benchdata.Files() {
		if filepath.Base(file.Path) != name {
			continue
		}
		f, err := os.Open(filepath.Join(dir, name))
		if err != nil {
			return nil, err
		}
		defer f.Close()
		data, err := io.ReadAll(io.LimitReader(f, file.Size+1))
		if err != nil {
			return nil, err
		}
		if int64(len(data)) != file.Size || fmt.Sprintf("%x", sha256.Sum256(data)) != file.SHA256 {
			return nil, fmt.Errorf("%s does not match the pinned revision", name)
		}
		return parseSplit(bytes.NewReader(data), name)
	}
	return nil, errors.New("unknown split")
}

func parseSplit(input io.Reader, name string) ([]record, error) {
	xml := strings.HasPrefix(name, "xml_")
	label := "Valid"
	if xml {
		label = ""
	} else if name == "anomalousTrafficTest.txt" {
		label = "Anomaly"
	}
	var out []record
	var lines []string
	flush := func() error {
		if len(lines) == 0 || label == "" {
			return errors.New("missing request or label")
		}
		r, err := parseRecord(lines, xml)
		if err != nil {
			return fmt.Errorf("%s record %d: %w", name, len(out)+1, err)
		}
		r.label = label
		out = append(out, r)
		lines = lines[:0]
		return nil
	}
	sc := bufio.NewScanner(input)
	sc.Buffer(nil, 8<<20)
	for sc.Scan() {
		s := sc.Text()
		if xml {
			switch {
			case strings.HasPrefix(s, "Start - Id: "):
				if label != "" || len(lines) != 0 {
					return nil, errors.New("unclosed record")
				}
				continue
			case strings.HasPrefix(s, "class: "):
				label = strings.TrimSpace(s[7:])
				continue
			case strings.HasPrefix(s, "End - Id: "):
				if err := flush(); err != nil {
					return nil, err
				}
				label = ""
				continue
			case label == "":
				continue
			}
		} else if len(lines) > 0 && strings.HasSuffix(s, " HTTP/1.1") && (strings.HasPrefix(s, "GET ") || strings.HasPrefix(s, "POST ") || strings.HasPrefix(s, "PUT ")) {
			if err := flush(); err != nil {
				return nil, err
			}
		}
		if len(lines) > 0 || s != "" {
			lines = append(lines, s)
		}
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	if xml {
		if label != "" || len(lines) > 0 {
			return nil, errors.New("truncated ECML record")
		}
	} else if err := flush(); err != nil {
		return nil, err
	}
	return out, nil
}

// Keep logical targets intact, even when the recorded headers would be
// rejected by a network parser. This code never opens a network connection.
func parseRecord(lines []string, xml bool) (record, error) {
	var r record
	method, rest, ok := strings.Cut(lines[0], " ")
	last := strings.LastIndex(rest, " HTTP/")
	if !ok || last < 1 {
		return r, errors.New("missing request line")
	}
	r.method, r.target, r.proto = method, rest[:last], rest[last+1:]
	if strings.HasPrefix(r.target, "http://") || strings.HasPrefix(r.target, "https://") {
		_, authority, _ := strings.Cut(r.target, "://")
		_, path, _ := strings.Cut(authority, "/")
		r.target = "/" + path
	}
	r.headers = make(http.Header)
	for i := 1; i < len(lines); i++ {
		if lines[i] == "" {
			r.body = strings.TrimRight(strings.Join(lines[i+1:], "\n"), "\n")
			if xml && r.method == "GET" && r.body == "null" {
				r.body = ""
			}
			return r, nil
		}
		key, value, ok := strings.Cut(lines[i], ":")
		if !ok || key == "" {
			return r, errors.New("malformed header")
		}
		r.headers.Add(key, strings.TrimSpace(value))
	}
	return r, errors.New("missing header terminator")
}

func (r record) input() requestprofile.Input {
	x := requestprofile.Input{Method: r.method, Target: r.target}
	media, _, _ := strings.Cut(r.headers.Get("Content-Type"), ";")
	if strings.EqualFold(strings.TrimSpace(media), "application/x-www-form-urlencoded") {
		x.Form = r.body
	}
	return x
}

func (r record) uniform() http.Header {
	h := http.Header{"Host": {"benchmark.invalid"}, "User-Agent": {"OfflineBenchmark/1.0"}, "Accept": {"*/*"}}
	if r.body != "" || r.method == "POST" || r.method == "PUT" {
		h.Set("Content-Length", strconv.Itoa(len(r.body)))
		if ct := r.headers.Get("Content-Type"); ct != "" {
			h.Set("Content-Type", ct)
		}
	}
	return h
}

// A separate client-encoding sensitivity check. Encode literal spaces and
// stray percent signs once. Preserve all existing escapes and do not touch
// methods, bodies, parameter boundaries, labels, or the original two tracks.
func serialized(s string) string {
	hex := func(b byte) bool { return b >= 'a' && b <= 'f' || b >= 'A' && b <= 'F' || b >= '0' && b <= '9' }
	var out strings.Builder
	for i := 0; i < len(s); i++ {
		switch {
		case s[i] == '%' && (i+2 >= len(s) || !hex(s[i+1]) || !hex(s[i+2])):
			out.WriteString("%25")
		case s[i] == ' ':
			out.WriteString("%20")
		default:
			out.WriteByte(s[i])
		}
	}
	return out.String()
}

// clientRetry is a separate offline view of a rejected request. Keep the
// original record intact. Only serialize origin-form targets, without
// inventing paths, decoding escapes, or rebuilding parameter lists.
func (r record) clientRetry() (record, string) {
	if !strings.HasPrefix(r.target, "/") || strings.ContainsAny(r.target, "\r\n") {
		return r, "other"
	}
	path, _, _ := strings.Cut(r.target, "?")
	_, err := url.PathUnescape(path)
	space := strings.Contains(r.target, " ")
	var cause string
	switch {
	case space && err != nil:
		cause = "space_and_bad_path_escape"
	case space:
		cause = "space"
	case err != nil:
		cause = "bad_path_escape"
	default:
		return r, "other"
	}
	r.target = serialized(r.target)
	return r, cause
}

// admitted tests the unmodified request line against Go's HTTP/1 parser.
// Always account for rejected records in the full uniform totals. Never
// forward a recorded request or let a parsed URL change the WAF input.
func (r record) admitted() bool {
	req := r.readHTTP1(false)
	if req == nil {
		return false
	}
	req.Body.Close()
	return true
}

func (r record) readHTTP1(cookies bool) *http.Request {
	return r.readWithHeaders(cookies, false)
}
func (r record) readWithHeaders(cookies, restore bool) *http.Request {
	if strings.ContainsAny(r.method+r.target+r.proto, "\r\n") {
		return nil
	}
	var raw bytes.Buffer
	fmt.Fprintf(&raw, "%s %s %s\r\n", r.method, r.target, r.proto)
	h := r.uniform()
	var keys []string
	if restore {
		keys = []string{"Cookie", "User-Agent", "Accept-Encoding", "Accept-Language"}
	} else if cookies {
		keys = []string{"Cookie"}
	}
	for _, key := range keys {
		values := r.headers.Values(key)
		if len(values) > 0 {
			h.Del(key)
		}
		for _, value := range values {
			if strings.ContainsAny(value, "\r\n") {
				return nil
			}
			h.Add(key, value)
		}
	}
	if err := h.Write(&raw); err != nil {
		return nil
	}
	raw.WriteString("\r\n")
	raw.WriteString(r.body)
	req, err := http.ReadRequest(bufio.NewReader(&raw))
	if err != nil {
		return nil
	}
	if req.RequestURI != r.target || req.Method != r.method || req.Proto != r.proto {
		req.Body.Close()
		return nil
	}
	return req
}
