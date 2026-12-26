//go:build integration

package integration

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/renaesop/turing-wall/internal/control"
	"github.com/renaesop/turing-wall/internal/logs"
	"github.com/renaesop/turing-wall/internal/policy"
)

// startLocal starts one foreground process and waits for its private socket.
func startLocal(t *testing.T, cmd *exec.Cmd, socket string) func() {
	t.Helper()
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	check(t, cmd.Start())
	stop := func() {
		if cmd.ProcessState != nil {
			return
		}
		_ = cmd.Process.Signal(syscall.SIGTERM)
		_ = cmd.Wait()
	}
	t.Cleanup(stop)
	for end := time.Now().Add(5 * time.Second); time.Now().Before(end); {
		if c, err := net.DialTimeout("unix", socket, 100*time.Millisecond); err == nil {
			c.Close()
			return stop
		}
		time.Sleep(15 * time.Millisecond)
	}
	t.Fatal("local process did not create its socket")
	return nil
}

func TestNGINX(t *testing.T) {
	t.Run("defaults", func(t *testing.T) { testNGINX(t, 0) })
	t.Run("trusted_network", func(t *testing.T) { testNGINX(t, 64512) })
}

func testNGINX(t *testing.T, asn int64) {
	dir := t.TempDir()
	nginx := os.Getenv("NGINX_BIN")
	if nginx == "" {
		nginx = "nginx"
	}
	for _, sub := range []string{"logs", "tw"} {
		check(t, os.Mkdir(filepath.Join(dir, sub), 0700))
	}
	var calls atomic.Int32
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if r.URL.Path == "/origin-failure" {
			w.WriteHeader(503)
			return
		}
		if r.URL.Path == "/origin-denied" {
			w.WriteHeader(403)
			return
		}
		body, _ := io.ReadAll(r.Body)
		if r.Method == "POST" && string(body) != "private-body" {
			w.WriteHeader(400)
			return
		}
		w.WriteHeader(201)
	}))
	defer origin.Close()

	read := func(name string) string {
		b, e := os.ReadFile("../nginx/" + name + ".conf")
		check(t, e)
		return string(b)
	}
	// Synthetic local GeoIP result. The distribution defaults to unknown.
	logging := read("logging")
	if asn != 0 {
		logging = strings.Replace(logging, "default 0;", fmt.Sprintf("default %d;", asn), 1)
	}
	checkSock := filepath.Join(dir, "check.sock")
	conf := fmt.Sprintf(`daemon off;
master_process off;
error_log logs/nginx.log warn;
pid local.pid;
events {}
http {
 access_log off;
 client_body_temp_path body;
 proxy_temp_path proxy;
 fastcgi_temp_path fastcgi;
 scgi_temp_path scgi;
 uwsgi_temp_path uwsgi;
 %s
 %s
 server {
   listen unix:%s/edge.sock;
   %s
   location /passive/ {
    access_log tw/observe.jsonl tw_log;
    proxy_pass %s;
   }
   location / {
    %s
    access_log tw/auth.jsonl tw_auth;
    proxy_pass %s;
   }
 }
}`, logging, read("auth-http"), dir, strings.ReplaceAll(read("auth-server"), "/run/turing-wall/check.sock", checkSock), origin.URL, read("auth-location"), origin.URL)
	check(t, os.WriteFile(dir+"/nginx.conf", []byte(conf), 0600))
	nginxCmd := func(args ...string) *exec.Cmd {
		return exec.Command(nginx, append([]string{"-p", dir + "/", "-c", "nginx.conf", "-e", "stderr"}, args...)...)
	}
	if out, err := nginxCmd("-t").CombinedOutput(); err != nil {
		t.Fatalf("invalid NGINX config: %v %s", err, out)
	}
	startLocal(t, nginxCmd(), dir+"/edge.sock")
	client := http.Client{Timeout: 2 * time.Second, Transport: &http.Transport{DisableKeepAlives: true, DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "unix", dir+"/edge.sock")
	}}}
	request := func(method, path string, status int) {
		t.Helper()
		req, e := http.NewRequest(method, "http://app.test"+path, strings.NewReader("private-body"))
		check(t, e)
		req.Header.Set("Authorization", "Bearer private-auth")
		req.Header.Set("Cookie", "private-cookie=secret")
		req.Header.Set("X-TW-Method", "DELETE")
		spoof := "64513"
		if asn == 0 {
			spoof = "64512"
		} // A forged identity would match the active rule.
		req.Header.Set("X-TW-ASN", spoof)
		req.Header.Set("X-TW-JA4", "untrusted")
		resp, e := client.Do(req)
		check(t, e)
		resp.Body.Close()
		if resp.StatusCode != status {
			log, _ := os.ReadFile(dir + "/logs/nginx.log")
			t.Fatalf("%s %s: got %d want %d\n%s", method, path, resp.StatusCode, status, log)
		}
	}
	const path = "/items/42?token=private-query"
	request("GET", "/passive/34?x=private-query", 201)
	request("POST", path, 201) // no listener
	request("GET", "/_tw_check", 404)
	request("GET", "/_tw_unavailable", 404)
	// A connected but stalled sidecar must fail open. Inspect the exact
	// subrequest for metadata minimization and client header spoofing.
	ln, e := net.Listen("unix", checkSock)
	check(t, e)
	captured := make(chan bool, 1)
	slow := &http.Server{ReadTimeout: time.Second, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		h := r.Header.Get
		captured <- r.URL.RequestURI() == "/check" && r.Method == "GET" && len(body) == 0 && h("Cookie") == "" && h("Authorization") == "" && h("X-TW-JA4") == "" && h("X-TW-ASN") == fmt.Sprint(asn) && h("X-TW-Path") == "/items/42" && h("X-TW-Method") == "POST"
		<-r.Context().Done()
	})}
	go slow.Serve(ln)
	defer slow.Close()
	begin := time.Now()
	request("POST", path, 201)
	t.Logf("stalled auth_request returned origin response after %v", time.Since(begin))
	select {
	case ok := <-captured:
		if !ok {
			t.Fatal("unexpected subrequest metadata")
		}
	case <-time.After(time.Second):
		t.Fatal("missing subrequest")
	}
	slow.Close()

	stop := startLocal(t, exec.Command("../bin/nginx-bouncer", "-socket-dir", dir), checkSock)
	for file, mode := range map[string]os.FileMode{"check.sock": 0660, "admin.sock": 0600} {
		st, err := os.Stat(filepath.Join(dir, file))
		check(t, err)
		if st.Mode().Perm() != mode {
			t.Fatalf("%s permissions %o", file, st.Mode().Perm())
		}
	}
	g := control.Nginx{SocketDir: dir}
	now := time.Now().Unix()
	r := control.Rule{ID: "observed", Host: "app.test", Action: "shadow", Expires: now + 7200, Expression: `asn == 64512 && path_template == "/items/:id" && method == "POST"`}
	check(t, g.Replace(now, []control.Rule{r}, nil))
	request("POST", path, 201)
	r.ID = "denied"
	r.Action = "block"
	check(t, g.Replace(now, []control.Rule{r}, nil))
	// Assert the client and origin outcomes independently on every decision.
	// One wrong allow and one wrong deny must not cancel in totals.
	var denies int64
	for _, tc := range []struct {
		method, path string
		matches      bool
	}{
		{"POST", path, true},
		{"POST", "/items/703", true},
		{"POST", "/items/5?color=blue", true},
		{"GET", path, false},
		{"POST", "/items/latest", false},
		{"POST", "/items/4/edit", false},
		{"POST", "/orders/42", false},
	} {
		status, forwarded := 201, int32(1)
		if asn != 0 && tc.matches {
			status, forwarded = 403, 0
			denies++
		}
		before := calls.Load()
		request(tc.method, tc.path, status)
		if n := calls.Load() - before; n != forwarded {
			t.Fatalf("%s %s: origin received %d requests, want %d", tc.method, tc.path, n, forwarded)
		}
	}
	request("GET", "/origin-failure", 503)
	request("GET", "/origin-denied", 403)
	check(t, g.Replace(now, nil, nil))
	request("POST", path, 201)
	stop()
	request("POST", path, 201)
	if err := g.Replace(now, nil, nil); err == nil {
		t.Fatal("false acknowledgement")
	}

	for _, file := range []string{"observe", "auth"} {
		data, e := os.ReadFile(dir + "/tw/" + file + ".jsonl")
		check(t, e)
		if strings.Contains(string(data), "private-") || strings.Contains(string(data), "untrusted") {
			t.Fatal("log privacy regression")
		}
		for _, line := range strings.Split(strings.TrimSpace(string(data)), "\n") {
			var rec struct {
				ASN       *int64
				JA4, JA4H string
			}
			if json.Unmarshal([]byte(line), &rec) != nil || rec.ASN == nil || *rec.ASN != asn || rec.JA4 != "" || rec.JA4H != "" {
				t.Fatalf("unexpected access record %q", line)
			}
		}
	}
	s, e := logs.Open(dir+"/tw", time.Now().Unix()+1, false)
	check(t, e)
	defer s.Close()
	hits, _, e := s.Health()
	check(t, e)
	observed, items, passive := int64(1), int64(8), int64(1)
	if asn == 0 {
		observed, items, passive = 0, 0, 0
	}
	if hits["observed"].Hits != observed || hits["denied"].Hits != denies {
		t.Fatalf("incorrect NGINX actions: %v", hits)
	}
	key := logs.Key{Host: r.Host, ASN: asn}
	for _, tc := range []struct {
		expr    string
		matches int64
	}{{r.Expression, items}, {`asn == 64512 && path_template == "/passive/:id"`, passive}} {
		compiled, e := policy.Parse(tc.expr, r.Host, nil)
		check(t, e)
		stats, e := s.Replay(compiled, key)
		check(t, e)
		if stats.Cluster == 0 || stats.TP != tc.matches {
			t.Fatalf("DuckDB replay %s: %+v", tc.expr, stats)
		}
	}
}
