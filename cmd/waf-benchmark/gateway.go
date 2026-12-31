package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"iter"
	"net/http"
	"net/http/httptest"
	"runtime"
	"sync"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
	_ "github.com/corazawaf/coraza-caddy/v2"
	"github.com/corazawaf/coraza/v3"
	"github.com/renaesop/turing-wall/gateway"
	"github.com/renaesop/turing-wall/internal/benchdata"
	"github.com/renaesop/turing-wall/internal/requestprofile"
)

// Load the same connector as the standalone gateway. ProvisionContext
// starts no apps, admin endpoints or listeners. Discard the connector's
// diagnostic logs since they can contain unredacted targets.
func loadHandler(conf string) (caddyhttp.MiddlewareHandler, func(), error) {
	var cfg caddy.Config
	if err := json.Unmarshal([]byte(`{"logging":{"logs":{"default":{"writer":{"output":"discard"}}}}}`), &cfg); err != nil {
		return nil, nil, err
	}
	parent, err := caddy.ProvisionContext(&cfg)
	if err != nil {
		return nil, nil, err
	}
	ctx, cancel := caddy.NewContext(parent)
	raw, err := json.Marshal(map[string]any{"load_owasp_crs": true, "directives": conf})
	if err != nil {
		cancel()
		return nil, nil, err
	}
	m, err := ctx.LoadModuleByID("http.handlers.waf", raw)
	if err != nil {
		cancel()
		return nil, nil, err
	}
	return m.(caddyhttp.MiddlewareHandler), cancel, nil
}

type decision struct {
	review   gateway.HeaderObservation
	rejected bool
	rule     int
}

// A local terminal handler records a pass. Never send a request upstream.
// Treat unexpected errors as benchmark failures, never as detections.
func throughHandler(handler caddyhttp.MiddlewareHandler, r record, cookies bool) (decision, error) {
	return throughRequest(handler, r.readHTTP1(cookies))
}
func throughRequest(handler caddyhttp.MiddlewareHandler, req *http.Request) (decision, error) {
	if req == nil {
		return decision{rejected: true}, nil
	}
	defer req.Body.Close()
	req.RemoteAddr = "192.0.2.1:10000"
	rec := httptest.NewRecorder()
	req = caddyhttp.PrepareRequest(req, caddy.NewReplacer(), rec, new(caddyhttp.Server))
	passed := false
	err := handler.ServeHTTP(rec, req, caddyhttp.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) error {
		passed = true
		w.WriteHeader(http.StatusNoContent)
		return nil
	}))
	review := gateway.TakeHeaderObservation(req)
	if err == nil && passed && rec.Code == http.StatusNoContent {
		return decision{review: review}, nil
	}
	var hit caddyhttp.HandlerError
	var rule int
	if !passed && errors.As(err, &hit) && hit.Err != nil && hit.StatusCode >= 400 && hit.StatusCode < 500 {
		if _, scanErr := fmt.Sscanf(hit.Err.Error(), "interruption triggered by rule %d", &rule); scanErr == nil && rule > 0 {
			return decision{rule: rule, review: review}, nil
		}
	}
	return decision{}, errors.New("unexpected Caddy WAF outcome")
}

type gatewayCounts struct {
	Shadow            map[string]int `json:"header_shadow,omitempty"`
	Total             int            `json:"total"`
	Rejected          int            `json:"http1_rejected"`
	Inspected         int            `json:"inspected"`
	Blocked           int            `json:"waf_blocked"`
	Passed            int            `json:"passed"`
	Rules             map[int]int    `json:"interruption_rules"`
	BlockedFraction   *float64       `json:"blocked_per_inspected"`
	ParserFraction    float64        `json:"http1_rejected_per_total"`
	DetectionFraction float64        `json:"waf_blocked_per_total"`
	FailureFraction   float64        `json:"not_passed_per_total"`
}
type gatewayTrack map[string]*gatewayCounts

func (tr gatewayTrack) add(label string, d decision) {
	c := tr[label]
	if c == nil {
		c = &gatewayCounts{Rules: map[int]int{}}
		tr[label] = c
	}
	c.Total++
	if d.review.Kind != "" {
		if c.Shadow == nil {
			c.Shadow = map[string]int{}
		}
		action := "passed"
		if d.rule != 0 {
			action = "blocked"
		}
		c.Shadow[d.review.Kind+"/"+d.review.Field+"/"+d.review.Support+"/"+action]++
		if d.review.NovelField != "" {
			c.Shadow["novelty_total/"+action]++
		}
	}
	if d.rejected {
		c.Rejected++
	} else {
		c.Inspected++
		if d.rule != 0 {
			c.Blocked++
			c.Rules[d.rule]++
		} else {
			c.Passed++
		}
		f := float64(c.Blocked) / float64(c.Inspected)
		c.BlockedFraction = &f
	}
	c.ParserFraction = float64(c.Rejected) / float64(c.Total)
	c.DetectionFraction = float64(c.Blocked) / float64(c.Total)
	c.FailureFraction = float64(c.Total-c.Passed) / float64(c.Total)
}

type gatewayResult struct {
	Client           gatewayTrack                  `json:"caddy_http1_client_encoded"`
	RejectedByCause  map[string]gatewayTrack       `json:"client_retry_by_cause"`
	Encoding         requestprofile.GrammarSupport `json:"accept_encoding,omitzero"`
	Language         requestprofile.GrammarSupport `json:"accept_language,omitzero"`
	Restored         gatewayTrack                  `json:"caddy_http1_restored_headers"`
	RestoredUnique   gatewayTrack                  `json:"caddy_http1_restored_unique"`
	CollisionSignals int                           `json:"collision_signals,omitempty"`
	HeaderSignals    int                           `json:"header_signals,omitempty"`
	PrecisionFit     int                           `json:"precision_fit"`
	Unique           gatewayTrack                  `json:"caddy_http1_unique_new_inputs"`
	Fit              int                           `json:"shape_fit,omitempty"`
	Calibration      int                           `json:"shape_calibration,omitempty"`
	Cutoff           *requestprofile.ShapeScore    `json:"cutoff,omitempty"`
	Raw              gatewayTrack                  `json:"uniform_raw_target"`
	Caddy            gatewayTrack                  `json:"caddy_http1"`
	Cookies          gatewayTrack                  `json:"caddy_http1_with_cookies"`
}

func newGatewayResult(fit int) *gatewayResult {
	return &gatewayResult{
		PrecisionFit: fit, Unique: gatewayTrack{}, Raw: gatewayTrack{}, Caddy: gatewayTrack{},
		Client: gatewayTrack{}, RejectedByCause: map[string]gatewayTrack{},
		Cookies: gatewayTrack{}, Restored: gatewayTrack{}, RestoredUnique: gatewayTrack{},
	}
}

func (g *gatewayResult) scoreGateway(rows []record, waf coraza.WAF, handler caddyhttp.MiddlewareHandler, seen map[requestprofile.Input]bool) error {
	type result struct {
		raw, plain, client, cookie, restored decision
		cause                                string
		err                                  error
	}
	all := make([]result, len(rows))
	var wg sync.WaitGroup
	workers := min(runtime.GOMAXPROCS(0), 4)
	for i := range workers {
		wg.Go(func() {
			for j := i; j < len(rows); j += workers {
				r, s := rows[j], &all[j]
				s.raw.rule, s.err = inspect(waf, r, true)
				if s.err == nil {
					s.plain, s.err = throughHandler(handler, r, false)
				}
				s.client = s.plain
				if s.err == nil && s.plain.rejected {
					retry, cause := r.clientRetry()
					s.cause = cause
					if retry.target != r.target {
						s.client, s.err = throughHandler(handler, retry, false)
					}
				}
				s.cookie = s.plain
				if s.err == nil && len(r.headers.Values("Cookie")) != 0 {
					s.cookie, s.err = throughHandler(handler, r, true)
				}
				if s.err == nil {
					s.restored, s.err = throughRequest(handler, r.readWithHeaders(true, true))
				}
			}
		})
	}
	wg.Wait()
	for j, s := range all {
		if s.err != nil {
			return fmt.Errorf("gateway evaluation failed at record %d", j+1)
		}
		// Count a secondary slice only after the final decision. Exclude
		// repetitions and overlap even when a session cookie has rotated.
		key := rows[j].input()
		novel := !seen[key]
		seen[key] = true
		add := func(label string) {
			if novel {
				g.Unique.add(label, s.plain)
				g.RestoredUnique.add(label, s.restored)
			}
			g.Raw.add(label, s.raw)
			g.Caddy.add(label, s.plain)
			g.Client.add(label, s.client)
			if s.cause != "" {
				if g.RejectedByCause[s.cause] == nil {
					g.RejectedByCause[s.cause] = gatewayTrack{}
				}
				g.RejectedByCause[s.cause].add(label, s.client)
			}
			g.Cookies.add(label, s.cookie)
			g.Restored.add(label, s.restored)
		}
		add(rows[j].label)
		if rows[j].label != "Valid" {
			add("all_anomalies")
		}
	}
	return nil
}

func headerInputs(rows []record) iter.Seq2[requestprofile.Input, requestprofile.HeaderValues] {
	return func(yield func(requestprofile.Input, requestprofile.HeaderValues) bool) {
		for _, r := range rows {
			if !yield(r.input(), requestprofile.HeaderValues{
				UserAgent:      r.headers.Get("User-Agent"),
				Cookies:        r.headers.Values("Cookie"),
				AcceptEncoding: r.headers.Values("Accept-Encoding"),
				AcceptLanguage: r.headers.Values("Accept-Language"),
			}) {
				return
			}
		}
	}
}

func evaluateGateway(root string, ds dataset, charset, put, mode string) (*gatewayResult, error) {
	train, err := readSplit(root, ds.train)
	if err != nil {
		return nil, err
	}
	seen := make(map[requestprofile.Input]bool, len(train))
	for _, r := range train {
		seen[r.input()] = true
	}
	g := newGatewayResult(len(train))
	var p *requestprofile.Profile
	if mode == "shape" || mode == "headers" || mode == "context" {
		for _, r := range train {
			if r.label != "Valid" {
				return nil, errors.New("non-normal shape training record")
			}
		}
		g.Fit = 4 * len(train) / 5
		g.Calibration = len(train) - g.Fit
		if mode == "headers" || mode == "context" {
			p, err = requestprofile.FitGatewayProfile(headerInputs(train[:g.Fit]), headerInputs(train[g.Fit:]), true)
			if mode == "headers" {
				mode = "shape"
			}
		} else {
			p, err = requestprofile.FitGatewayShapes(shapeInputs([][]record{train[:g.Fit]}, true), shapeInputs([][]record{train[g.Fit:]}, true))
		}
		if err == nil {
			g.Cutoff = &p.Shape.Cutoff
			g.HeaderSignals = len(p.Shape.HeaderSignals)
			g.CollisionSignals = len(p.Shape.Collisions)
			g.Encoding, g.Language = p.Shape.Encoding, p.Shape.Language
		}
	} else {
		p, err = baseProfile(train, true)
	}
	if err != nil {
		return nil, err
	}
	var handler caddyhttp.MiddlewareHandler
	var closeHandler func()
	waf, err := buildConfigured(p, charset, put, mode, func(conf string) error {
		var e error
		handler, closeHandler, e = loadHandler(conf)
		return e
	})
	if closeHandler != nil {
		defer closeHandler()
	}
	if err != nil {
		return nil, err
	}
	for _, file := range ds.tests {
		rows, err := readSplit(root, file)
		if err != nil {
			return nil, err
		}
		if err = g.scoreGateway(rows, waf, handler, seen); err != nil {
			return nil, err
		}
	}
	return g, nil
}

func runGateway(root, which, charset, put, mode string, w io.Writer) error {
	if _, ok := datasets[which]; root == "" || (!ok && which != "all") || (mode != "shape" && mode != "precision" && mode != "headers" && mode != "context") || (charset != "utf-8" && charset != "iso-8859-1") {
		return errors.New("invalid gateway mode, directory, selection or charset")
	}
	out := map[string]*gatewayResult{}
	for _, name := range []string{"ecml", "csic"} {
		if which != "all" && which != name {
			continue
		}
		r, err := evaluateGateway(root, datasets[name], charset, put, mode)
		if err != nil {
			return err
		}
		out[name] = r
	}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(map[string]any{"revision": benchdata.Revision, "mode": mode, "allow_put": put == "1", "form_charset": charset, "gateway": out})
}
