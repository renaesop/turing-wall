// Package bouncer handles leased auth_request decisions on a local socket.
// The control plane owns replay, approval and rule lifetime.
package bouncer

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"reflect"
	"regexp"
	"sort"
	"strings"
	"sync/atomic"
	"time"

	"github.com/renaesop/turing-wall/internal/policy"
)

type Rule struct {
	ID         string             `json:"rule_id"`
	Host       string             `json:"host"`
	Action     string             `json:"action"`
	Expires    int64              `json:"expires"`
	Expression string             `json:"expression"`
	All        []policy.Predicate `json:"all"`
}
type Snapshot struct {
	Until int64  `json:"until"`
	Rules []Rule `json:"rules"`
}

var validID = regexp.MustCompile("^[a-zA-Z0-9_-]{1,64}$")
var errInvalid = errors.New("invalid NGINX rule snapshot")

func (s *Snapshot) validate(now int64) error {
	if s.Until <= now || s.Until > now+95 || len(s.Rules) > 100 {
		return errInvalid
	}
	seen := map[string]bool{}
	for _, r := range s.Rules {
		if r.Host == "" || !validID.MatchString(r.ID) || seen[r.ID] || r.Expires <= now || (r.Action != "shadow" && r.Action != "block") {
			return errInvalid
		}
		seen[r.ID] = true
		parsed, err := policy.Parse(r.Expression, r.Host, nil)
		if err != nil || !reflect.DeepEqual(parsed.Predicates(), r.All) {
			return errInvalid
		}
	}
	sort.SliceStable(s.Rules, func(i, j int) bool { return s.Rules[i].Action == "block" && s.Rules[j].Action == "shadow" })
	return nil
}

type Server struct{ current atomic.Pointer[Snapshot] }

// Admin is reachable only on the owner's private control socket.
func (s *Server) Admin(w http.ResponseWriter, r *http.Request) {
	if r.Method != "PUT" || r.URL.Path != "/rules" {
		http.NotFound(w, r)
		return
	}
	d := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20))
	d.DisallowUnknownFields()
	var next Snapshot
	if d.Decode(&next) != nil || d.Decode(new(any)) != io.EOF || next.validate(time.Now().Unix()) != nil {
		http.Error(w, "invalid snapshot", http.StatusBadRequest)
		return
	}
	s.current.Store(&next)
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]int{"count": len(next.Rules)})
}

// Check receives only fields overwritten by the internal NGINX location.
// It never calls a model, filesystem, controller or network service.
func (s *Server) Check(w http.ResponseWriter, r *http.Request) {
	if r.Method != "GET" || r.URL.Path != "/check" {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	now := time.Now().Unix()
	snap := s.current.Load()
	if snap == nil || snap.Until <= now {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	h := r.Header.Get
	path, _, _ := strings.Cut(h("X-TW-Path"), "?")
	host := strings.ToLower(h("X-TW-Host"))
	if host != "" && strings.HasPrefix(path, "/") {
		a := map[string]string{"host": host, "method": h("X-TW-Method"), "path": path, "path_template": policy.Template(path),
			"client_ip": h("X-TW-IP"), "country": h("X-TW-Country"), "asn": h("X-TW-ASN"), "ja4": h("X-TW-JA4"), "ja4h": h("X-TW-JA4H")}
		for _, rule := range snap.Rules {
			if rule.Expires <= now || host != rule.Host || !policy.MatchAll(rule.All, a) {
				continue
			}
			w.Header().Set("X-TW-Rule", rule.ID)
			w.Header().Set("X-TW-Action", rule.Action)
			if rule.Action == "block" {
				w.WriteHeader(http.StatusForbidden)
				return
			}
			break
		}
	}
	w.WriteHeader(http.StatusNoContent)
}
