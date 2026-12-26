package control

import (
	"context"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"testing"

	"github.com/renaesop/turing-wall/internal/bouncer"
	"github.com/renaesop/turing-wall/internal/logs"
)

func TestLogOnlyNeverPublishes(t *testing.T) {
	f := setup(t)
	cfg := f.cfg
	cfg.Gateway = NginxLog
	cfg.StateDB = filepath.Join(t.TempDir(), "observe.sqlite")
	c, err := New(cfg)
	must(t, err)
	defer c.Close()
	for i := int64(1); i <= 7; i++ {
		f.write(t, f.now-i*logs.Day-100, 200, 1, "regular")
	}
	f.write(t, f.now-10, 403, 80, "signal")
	must(t, c.Scan(f.now))
	must(t, c.Maintain(f.now))
	es, err := c.events("")
	must(t, err)
	if len(es) != 1 || es[0].Replay == nil || !es[0].Replay.Passed || es[0].Status != "needs_review" {
		t.Fatalf("expected observation: %+v", es)
	}
	if c.Action("mode", "review", f.now, false) == nil || c.Action("block", es[0].ID, f.now, false) == nil {
		t.Fatal("changed passive mode")
	}
	rules, err := c.rules()
	must(t, err)
	if len(rules) != 0 || f.snapshot.Load() != nil {
		t.Fatal("log-only published a rule")
	}
}

func TestNGINXApprovalAndRevoke(t *testing.T) {
	f, e := live(t)
	dir := t.TempDir()
	ln, err := net.Listen("unix", filepath.Join(dir, "admin.sock"))
	must(t, err)
	defer ln.Close()
	var s bouncer.Server
	srv := &http.Server{Handler: http.HandlerFunc(s.Admin)}
	go srv.Serve(ln)
	defer srv.Shutdown(context.Background())
	cfg := f.cfg
	cfg.Gateway = NginxAuth
	cfg.SocketDir = dir
	must(t, f.Close())
	active, err := New(cfg)
	must(t, err)
	f.Control = active
	for _, op := range []string{"challenge", "mode"} {
		id := e.ID
		if op == "mode" {
			id = "autonomous"
		}
		if f.Action(op, id, f.now, false) == nil {
			t.Fatal("unsupported action", op)
		}
	}
	must(t, f.Action("block", e.ID, f.now, false))
	rules, err := f.rules()
	must(t, err)
	if len(rules) != 1 || rules[0].Action != "block" || f.snapshot.Load() != nil {
		t.Fatal("wrong target")
	}
	must(t, f.Action("revoke", e.ID, f.now, false))
}

func TestRejectUnknownGatewayOptions(t *testing.T) {
	for _, cfg := range []Config{{Gateway: "typo"}, {Gateway: NginxAuth, SocketDir: "relative"}, {Gateway: NginxLog, Sampling: true}, {Gateway: NginxAuth, SocketDir: os.TempDir(), SlackSecret: "configured"}} {
		if _, err := cfg.gatewayAdapter(); err == nil {
			t.Fatal("unsafe configuration accepted")
		}
	}
}
