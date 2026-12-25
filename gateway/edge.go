package gateway

import (
	"encoding/json"
	"errors"
	"io"
	"math"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/caddyconfig/httpcaddyfile"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
	"github.com/oschwald/geoip2-golang/v2"
)

func init() {
	caddy.RegisterModule(admin{})
	caddy.RegisterModule(edge{})
	caddy.RegisterModule(helloMatcher{})
	httpcaddyfile.RegisterHandlerDirective("turing_wall", func(h httpcaddyfile.Helper) (caddyhttp.MiddlewareHandler, error) {
		h.Next()
		return new(edge), nil
	})
}

type edge struct {
	queue        chan map[string]any
	done         chan struct{}
	asn, country *geoip2.Reader
}

func (edge) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{ID: "http.handlers.turing_wall", New: func() caddy.Module { return new(edge) }}
}
func (e *edge) Provision(ctx caddy.Context) error {
	if srv, ok := ctx.Value(caddyhttp.ServerCtxKey).(*caddyhttp.Server); ok {
		attachHello(srv)
	}
	var err error
	for k, p := range map[string]**geoip2.Reader{"ASN_DB": &e.asn, "COUNTRY_DB": &e.country} {
		if path := os.Getenv(k); path != "" {
			*p, err = geoip2.Open(path)
			if err != nil {
				return err
			}
		}
	}
	e.queue = make(chan map[string]any, 4096)
	e.done = make(chan struct{})
	go e.writeLogs()
	return nil
}
func (e *edge) Cleanup() error {
	if e.queue != nil {
		close(e.queue)
		<-e.done
	}
	if e.asn != nil {
		e.asn.Close()
	}
	if e.country != nil {
		e.country.Close()
	}
	return nil
}

func (e *edge) writeLogs() {
	defer close(e.done)
	days, _ := strconv.Atoi(os.Getenv("SHADOW_DAYS"))
	retention := time.Duration(max(14, min(28, days)+1)) * 24 * time.Hour
	dir := os.Getenv("LOG_DIR")
	if dir == "" {
		dir = "data/logs"
	}
	var f *os.File
	var hour string
	for record := range e.queue {
		now := time.Now().UTC()
		key := now.Format("20060102-15")
		if hour != key || f == nil {
			if f != nil {
				f.Close()
			}
			os.MkdirAll(dir, 0700)
			hour = key
			f, _ = os.OpenFile(filepath.Join(dir, "access-"+key+".jsonl"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0600)
			if f == nil {
				continue
			}
			files, _ := filepath.Glob(filepath.Join(dir, "access-????????-??.jsonl"))
			for _, path := range files {
				if info, err := os.Stat(path); err == nil && now.Sub(info.ModTime()) > retention {
					os.Remove(path)
				}
			}
		}
		if err := json.NewEncoder(f).Encode(record); err != nil {
			f.Close()
			f = nil
		}
	}
	if f != nil {
		f.Close()
	}
}

var digits = regexp.MustCompile("^[0-9]+$")
var uuid = regexp.MustCompile("(?i)^[a-f0-9]{8}(-[a-f0-9]{4}){3}-[a-f0-9]{12}$")
var hash = regexp.MustCompile("(?i)^[a-f0-9]{20,}$")

func normalize(path string) string {
	parts := strings.Split(path, "/")
	for i, s := range parts {
		switch {
		case digits.MatchString(s) || strings.Contains(s, "@"):
			parts[i] = ":id"
		case uuid.MatchString(s):
			parts[i] = ":uuid"
		case hash.MatchString(s):
			parts[i] = ":hash"
		}
	}
	return strings.Join(parts, "/")
}

// Observe only bytes downstream has actually consumed. Never pre-read or replace a body.
type tap struct {
	io.ReadCloser
	mu  sync.Mutex
	buf []byte
}

func (t *tap) Read(p []byte) (int, error) {
	n, err := t.ReadCloser.Read(p)
	t.mu.Lock()
	t.buf = append(t.buf, p[:min(n, 2049-len(t.buf))]...)
	t.mu.Unlock()
	return n, err
}

var opName = regexp.MustCompile("^[A-Za-z_][A-Za-z_0-9]{0,63}$")

func (t *tap) metadata(row map[string]any, sampling bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if len(t.buf) == 0 || len(t.buf) > 2048 {
		return
	}
	var obj map[string]any
	if json.Unmarshal(t.buf, &obj) != nil {
		return
	}
	keys := []string{}
	for k := range obj {
		if opName.MatchString(k) {
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)
	row["json_keys"] = keys[:min(len(keys), 64)]
	if name, ok := obj["operationName"].(string); ok && opName.MatchString(name) {
		row["operation_name"] = name
	}
	var counts [256]int
	for _, b := range t.buf {
		counts[b]++
	}
	entropy := 0.0
	for _, n := range counts {
		if n > 0 {
			p := float64(n) / float64(len(t.buf))
			entropy -= p * math.Log2(p)
		}
	}
	row["body_entropy"] = entropy
	if sampling {
		// Evidence limited to types and redacted key structure, even for unknown secrets.
		sample := map[string]string{}
		for _, k := range keys {
			switch obj[k].(type) {
			case []any:
				sample[k] = "[array]"
			case map[string]any:
				sample[k] = "[object]"
			default:
				sample[k] = "[REDACTED]"
			}
		}
		if b, err := json.Marshal(sample); err == nil && len(b) <= 2048 {
			row["sample"] = sample
		}
	}
}

func (e *edge) ServeHTTP(w http.ResponseWriter, r *http.Request, next caddyhttp.Handler) error {
	start := time.Now()
	now := start.Unix()
	host, _, err := net.SplitHostPort(r.Host)
	if err != nil {
		host = r.Host
	}
	ip, _, _ := net.SplitHostPort(r.RemoteAddr)
	addr, _ := netip.ParseAddr(ip)
	asn := int64(0)
	country := ""
	if e.asn != nil {
		if info, err := e.asn.ASN(addr); err == nil && info != nil {
			asn = int64(info.AutonomousSystemNumber)
		}
	}
	if e.country != nil {
		if info, err := e.country.Country(addr); err == nil && info != nil {
			country = info.Country.ISOCode
		}
	}
	fp := ""
	if ptr, ok := r.Context().Value(helloKey{}).(*string); ok {
		fp = *ptr
	}
	// net/http does not expose wire order. Keep this independent signal separate from JA4H.
	names := []string{}
	for k := range r.Header {
		names = append(names, strings.ToLower(k))
	}
	sort.Strings(names)
	proof := takeProof(r)
	path := strings.SplitN(r.URL.Path, "?", 2)[0]
	row := map[string]any{"host": host, "client_ip": ip, "asn": asn, "country": country, "ja4": fp, "ja4h": "",
		"method": r.Method, "path": path, "path_template": normalize(path)}
	s := applied.Load()
	id, action := s.match(now, row)
	row["header_set"] = digest(strings.Join(names, ","))
	row["matched_rule"] = id
	ua := r.UserAgent()
	row["ua"] = ua[:min(len(ua), 100)]
	row["body_len"] = max(r.ContentLength, 0)
	var body *tap
	if r.Body != nil && strings.EqualFold(strings.TrimSpace(strings.SplitN(r.Header.Get("Content-Type"), ";", 2)[0]), "application/json") {
		body = &tap{ReadCloser: r.Body}
		r.Body = body
	}
	rec := caddyhttp.NewResponseRecorder(w, nil, nil)
	binding := strings.Join([]string{id, host, ip, fp, ua}, "\x00")
	err = nil
	switch {
	case action == "block":
		http.Error(rec, "Forbidden", 403)
	case action == "challenge" && !verified(proof, binding, now):
		challenge(rec, r, binding)
	default:
		if action == "challenge" {
			action = "passed"
		}
		err = next.ServeHTTP(rec, r)
	}
	code := rec.Status()
	if code == 0 {
		code = 200
		var he caddyhttp.HandlerError
		if errors.As(err, &he) {
			code = he.StatusCode
		} else if err != nil {
			code = 500
		}
	}
	if body != nil {
		sampling := false
		if s != nil && now < s.Until {
			for _, v := range s.Samples {
				if now < v.Expires && v.Host == host && v.JA4 == fp && v.ASN == asn {
					sampling = true
				}
			}
		}
		body.metadata(row, sampling)
	}
	row["status"] = code
	row["action"] = action
	row["ts"] = float64(time.Now().UnixMilli()) / 1000
	row["latency_ms"] = time.Since(start).Milliseconds()
	select {
	case e.queue <- row:
	default:
	}
	return err
}
