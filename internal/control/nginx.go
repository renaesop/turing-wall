package control

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"path/filepath"
	"time"

	"github.com/renaesop/turing-wall/internal/bouncer"
	"github.com/renaesop/turing-wall/internal/policy"
)

const (
	NginxLog  = "nginx-log"
	NginxAuth = "nginx-auth"
)

func (c Config) gatewayAdapter() (GatewayAdapter, error) {
	switch c.Gateway {
	case "", "caddy":
		return Caddy{Admin: c.Admin}, nil
	case NginxAuth, NginxLog:
		if c.Sampling || c.SlackSecret != "" {
			return nil, errors.New("NGINX does not support sampling or Slack challenge approvals")
		}
		if c.Gateway == NginxLog {
			return observeOnly{}, nil
		}
		if !filepath.IsAbs(c.SocketDir) {
			return nil, errors.New("NGINX_SOCKET_DIR must be absolute")
		}
		return Nginx{SocketDir: c.SocketDir}, nil
	default:
		return nil, errors.New("TW_GATEWAY must be caddy, nginx-log or nginx-auth")
	}
}

type observeOnly struct{}

// No successful gateway acknowledgement is possible in passive mode.
func (observeOnly) Replace(_ int64, _ []Rule, _ []Sample) error { return denied }

type Nginx struct{ SocketDir string }

func (n Nginx) Replace(now int64, rules []Rule, samples []Sample) error {
	if len(samples) > 0 {
		return errors.New("NGINX does not support sampling")
	}
	snapshot := bouncer.Snapshot{Until: now + 90, Rules: make([]bouncer.Rule, 0, len(rules))}
	for _, r := range rules {
		p, err := policy.Parse(r.Expression, r.Host, nil)
		if err != nil {
			return err
		}
		if r.Host == "" || r.Action != "block" && r.Action != "shadow" {
			return errors.New("unsupported NGINX rule")
		}
		snapshot.Rules = append(snapshot.Rules, bouncer.Rule{ID: r.ID, Host: r.Host, Action: r.Action, Expires: r.Expires, Expression: p.Expression, All: p.Predicates()})
	}
	data, err := json.Marshal(snapshot)
	if err != nil {
		return err
	}
	req, err := http.NewRequest("PUT", "http://localhost/rules", bytes.NewReader(data))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	client := http.Client{Timeout: 3 * time.Second, Transport: &http.Transport{
		DisableKeepAlives: true,
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "unix", filepath.Join(n.SocketDir, "admin.sock"))
		},
	}, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	var ack struct {
		Count *int `json:"count"`
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1025))
	if err != nil || len(body) > 1024 || resp.StatusCode != http.StatusOK || json.Unmarshal(body, &ack) != nil || ack.Count == nil || *ack.Count != len(rules) {
		return errors.New("NGINX sidecar did not acknowledge snapshot")
	}
	return nil
}
