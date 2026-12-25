//go:build integration

// Package integration exercises only the local, isolated test services.
package integration

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/joho/godotenv"
	"github.com/renaesop/turing-wall/internal/control"
	"github.com/renaesop/turing-wall/internal/policy"
)

func check(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func get(client *http.Client, url, token string) (int, string) {
	r, err := http.NewRequest("GET", url, nil)
	if err != nil {
		return 0, ""
	}
	if token != "" {
		r.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := client.Do(r)
	if err != nil {
		return 0, ""
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		return 0, ""
	}
	return resp.StatusCode, string(b)
}

func wait(t *testing.T, condition func() bool) {
	t.Helper()
	for i := 0; i < 100; i++ {
		if condition() {
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatal("timed out waiting for local test service")
}

func TestCompose(t *testing.T) {
	cfg, err := godotenv.Read("../.env")
	check(t, err)
	client := &http.Client{Transport: &http.Transport{}, Timeout: 4 * time.Second}
	if code, b := get(client, "http://127.0.0.1:8090/", ""); code != 200 || b != "Turing Wall test origin" {
		t.Fatal("origin", code)
	}
	if status, _ := get(client, "http://127.0.0.1:8180/", ""); status != 401 {
		t.Fatal("missing console authentication")
	}
	for range 24 {
		if status, b := get(client, "http://127.0.0.1:8180/", cfg["ADMIN_TOKEN"]); status == 200 && strings.Contains(b, "Gateway synced") {
			return
		}
		time.Sleep(2 * time.Second)
	}
	t.Fatal("gateway did not acknowledge the control plane")
}

func addr(t *testing.T) string {
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	check(t, err)
	defer l.Close()
	return l.Addr().String()
}

func TestTLS(t *testing.T) {
	dir := t.TempDir()
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "origin") }))
	defer origin.Close()
	cert := exec.Command("openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1", "-subj", "/CN=localhost", "-addext", "subjectAltName=DNS:localhost", "-keyout", "key.pem", "-out", "cert.pem")
	cert.Dir = dir
	check(t, cert.Run())
	b, err := os.ReadFile("../gateway/Caddyfile")
	check(t, err)
	admin := addr(t)
	_, port, err := net.SplitHostPort(addr(t))
	check(t, err)
	site := "https://localhost:" + port
	cfg := strings.Replace(string(b), "route {", "tls cert.pem key.pem\n\troute {", 1)
	cfg = strings.Replace(cfg, "admin {", "auto_https disable_redirects\n\tadmin {", 1)
	cfg = strings.Split(cfg, "http://:9000 {")[0]
	check(t, os.WriteFile(filepath.Join(dir, "Caddyfile"), []byte(cfg), 0600))
	exe, err := filepath.Abs("../gateway/caddy")
	check(t, err)
	proc := exec.Command(exe, "run", "--config", "Caddyfile")
	proc.Dir = dir
	proc.Env = []string{"HOME=" + dir, "XDG_CONFIG_HOME=" + dir, "XDG_DATA_HOME=" + dir, "LOG_DIR=" + dir, "CADDY_LISTEN=" + admin, "UPSTREAM=" + strings.TrimPrefix(origin.URL, "http://"), "SITE_ADDRESS=" + site}
	proc.Stderr = os.Stderr
	check(t, proc.Start())
	defer func() { proc.Process.Signal(os.Interrupt); proc.Wait() }()
	push := func(rs []control.Rule) error { return control.Push("http://"+admin, rs, time.Now().Unix(), nil) }
	wait(t, func() bool { return push(nil) == nil })
	roots := x509.NewCertPool()
	pem, err := os.ReadFile(filepath.Join(dir, "cert.pem"))
	check(t, err)
	if !roots.AppendCertsFromPEM(pem) {
		t.Fatal("missing test certificate")
	}
	client := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots}}, Timeout: 3 * time.Second}
	defer client.CloseIdleConnections()
	wait(t, func() bool { _, b := get(client, site+"/api/12?key=hidden", ""); return b == "origin" })
	var row struct {
		Host, JA4, JA4H string
		Template        string `json:"path_template"`
	}
	wait(t, func() bool {
		files, _ := filepath.Glob(filepath.Join(dir, "*.jsonl"))
		if len(files) == 0 {
			return false
		}
		b, _ := os.ReadFile(files[0])
		line, _, _ := strings.Cut(string(b), "\n")
		if strings.Contains(line, "hidden") {
			t.Fatal("query leaked into telemetry")
		}
		return json.Unmarshal([]byte(line), &row) == nil
	})
	if row.Template != "/api/:id" || !strings.HasPrefix(row.JA4, "t") || !strings.HasPrefix(row.JA4H, "ge11") {
		t.Fatalf("unexpected metadata %+v", row)
	}
	// The negotiated HTTP/2 connection uses a separate header parser.
	h2 := &http.Client{Transport: &http.Transport{ForceAttemptHTTP2: true, TLSClientConfig: &tls.Config{RootCAs: roots}}, Timeout: 3 * time.Second}
	defer h2.CloseIdleConnections()
	req, err := http.NewRequest("GET", site+"/v2", nil)
	check(t, err)
	req.Header.Set("X-JA4H", "client-claimed")
	req.Header.Set("Cookie", "session=hidden")
	res, err := h2.Do(req)
	check(t, err)
	res.Body.Close()
	if res.ProtoMajor != 2 {
		t.Fatal(res.Proto)
	}
	wait(t, func() bool {
		files, _ := filepath.Glob(filepath.Join(dir, "*.jsonl"))
		for _, file := range files {
			raw, _ := os.ReadFile(file)
			for _, line := range strings.Split(string(raw), "\n") {
				var v struct{ Path, JA4H string }
				if json.Unmarshal([]byte(line), &v) == nil && v.Path == "/v2" {
					if strings.Contains(line, "hidden") || !strings.HasPrefix(v.JA4H, "ge20cn") {
						t.Fatalf("invalid HTTP/2 fingerprint %q", v.JA4H)
					}
					return true
				}
			}
		}
		return false
	})
	rule, err := policy.Parse(`ja4=="`+row.JA4+`" && path.startsWith("/api/")`, row.Host, nil)
	check(t, err)
	for _, tc := range []struct {
		action string
		code   int
	}{{"shadow", 200}, {"challenge", 429}, {"block", 403}} {
		check(t, push([]control.Rule{{ID: "test", Action: tc.action, Expression: rule.Expression, Expires: time.Now().Unix() + 60}}))
		if code, _ := get(client, site+"/api/12", ""); code != tc.code {
			t.Fatalf("%s got %d", tc.action, code)
		}
		if code, _ := get(client, site+"/health", ""); code != 200 {
			t.Fatal("rule applied to unrelated route")
		}
	}
	check(t, push(nil))
	if _, body := get(client, site+"/api/12", ""); body != "origin" {
		t.Fatal("rollback failed")
	}
	t.Run("review and approve", func(t *testing.T) {
		reviewThroughGateway(t, client, site, "http://"+admin, row.Host, row.JA4)
	})
}

// Drive a real TLS connection and a real Caddy admin socket from the Go
// controller. Only the reviewer and historical metadata are synthetic.
func reviewThroughGateway(t *testing.T, client *http.Client, site, admin, host, fp string) {
	t.Helper()
	dir := t.TempDir()
	const token = "local-test-only-credential-123456"
	reviewer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		data, err := io.ReadAll(r.Body)
		if err != nil || strings.Contains(string(data), "privatepart") || strings.Contains(string(data), token) || strings.Contains(string(data), "192.0.2.10") {
			t.Error("unmasked evidence")
		}
		reply := any(map[string]any{"reason": "fixture", "probability": 0.98})
		if strings.Contains(string(data), "probability of benign") {
			reply = map[string]any{"reason": "fixture", "probability": 0.02}
		}
		if strings.Contains(string(data), `"name":"Draft"`) {
			reply = map[string]string{"expression": `ja4 == "` + fp + `" && path.startsWith("/api/")`}
		}
		body, _ := json.Marshal(reply)
		json.NewEncoder(w).Encode(map[string]any{"choices": []any{map[string]any{"message": map[string]string{"content": string(body)}}}})
	}))
	defer reviewer.Close()
	ctrl, err := control.New(control.Config{Token: token, LogDir: dir, Admin: admin, StateDB: filepath.Join(dir, "test.sqlite"), ModelURL: reviewer.URL + "/v1", Model: "fixture", Days: 7, Top: 5, Min: 20})
	check(t, err)
	defer ctrl.Close()
	now := time.Now().Unix() - 1
	f, err := os.Create(filepath.Join(dir, "fixture.jsonl"))
	check(t, err)
	write := func(ts int64, ja string, status int) {
		_, err := fmt.Fprintf(f, `{"ts":%d,"host":%q,"ja4":%q,"path":"/api/privatepart","status":%d,"client_ip":"192.0.2.10"}`+"\n", ts, host, ja, status)
		check(t, err)
	}
	for i := int64(1); i <= 7; i++ {
		write(now-i*86400-100, "regular", 200)
	}
	for i := range 80 {
		write(now-100+int64(i), fp, 403)
	}
	check(t, f.Close())
	check(t, ctrl.Scan(now))
	console := httptest.NewServer(ctrl.Handler())
	defer console.Close()
	code, b := get(console.Client(), console.URL+"/triage", token)
	m := regexp.MustCompile(`/actions/challenge/([a-f0-9]{20})`).FindStringSubmatch(b)
	if code != 200 || len(m) != 2 || !strings.Contains(b, "(0/7)") || !strings.Contains(b, "(80/80)") {
		t.Fatal("approval or replay metrics missing")
	}
	if status, _ := get(client, site+"/api/12", ""); status != 200 {
		t.Fatal("rule activated before approval")
	}
	post := func(path string) {
		req, err := http.NewRequest("POST", console.URL+path, nil)
		check(t, err)
		req.Header.Set("Authorization", "Bearer "+token)
		result, err := console.Client().Do(req)
		check(t, err)
		result.Body.Close()
		if result.StatusCode != 200 {
			t.Fatalf("decision failed with %d", result.StatusCode)
		}
	}
	post(m[0])
	if status, _ := get(client, site+"/api/12", ""); status != 429 {
		t.Fatalf("challenge status %d", status)
	}
	post("/actions/emergency/all")
	if status, b := get(client, site+"/api/12", ""); status != 200 || b != "origin" {
		t.Fatal("emergency rollback failed")
	}
}
