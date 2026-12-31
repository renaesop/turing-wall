package gateway

import (
	"errors"
	"log/slog"
	"os"
	"strconv"
	"strings"

	"github.com/corazawaf/coraza/v3/experimental/plugins"
	"github.com/corazawaf/coraza/v3/experimental/plugins/plugintypes"
	"github.com/corazawaf/coraza/v3/types"
	"github.com/renaesop/turing-wall/internal/requestprofile"
)

func init() { plugins.RegisterOperator("twProfile", newProfileRule) }

type profileRule struct {
	model *requestprofile.Profile
	shape *requestprofile.ShapeDetector
	mode  string
}

func newProfileRule(options plugintypes.OperatorOptions) (plugintypes.Operator, error) {
	mode, path, ok := strings.Cut(options.Arguments, " ")
	if !ok || path == "" || (mode != "shadow" && mode != "enforce" && mode != "precision" && mode != "shape" && mode != "context") {
		return nil, errors.New("expected shadow, enforce, precision, shape or context and a profile path")
	}
	rule := &profileRule{mode: mode}
	if path == "off" {
		if mode != "shadow" {
			return nil, errors.New("enforcement requires a request profile")
		}
		return rule, nil
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	rule.model, err = requestprofile.Read(f)
	if err != nil {
		return nil, err
	}
	if rule.enforcesShape() || mode == "shadow" {
		rule.shape = rule.model.GatewayDetector()
	}
	if rule.enforcesShape() && rule.shape == nil {
		return nil, errors.New("shape mode requires a separately calibrated shape profile")
	}
	if mode == "context" && (rule.model.Shape.Review == nil || rule.model.Shape.Review.Agent.Fit == 0) {
		return nil, errors.New("context requires a calibrated header profile")
	}
	if mode == "precision" && (rule.model.Calibration == nil || rule.model.Version != requestprofile.CalibrationVersion) {
		return nil, errors.New("precision requires a newly trained v3 calibration")
	}
	return rule, nil
}

func (r *profileRule) enforcesShape() bool {
	return r.mode == "shape" || r.mode == "context"
}

// Run before the CRS blocking evaluation on the same buffered transaction. Do not read the HTTP
// stream again, change the request, or turn raw values into log messages.
func (r *profileRule) Evaluate(tx plugintypes.TransactionState, method string) bool {
	if r.model == nil {
		return false
	}
	v := tx.Variables()
	x := requestprofile.Input{Method: method, Target: v.RequestURIRaw().Get()}
	if strings.EqualFold(v.RequestBodyProcessor().Get(), "URLENCODED") {
		x.Form = v.RequestBody().Get()
	}
	reason, ok := r.model.Assess(x)
	if !ok {
		return false
	}
	// A shape violation can add a denial. An unsupported shape input
	// cannot authorize a reduction of the existing CRS score.
	complete := true
	familiarShape := false
	if r.shape != nil {
		var cookies []string
		if r.model.Shape.CookieFit > 0 {
			cookies = v.RequestHeaders().Get("Cookie")
		}
		f, err := r.shape.Inspect(x, cookies)
		complete = err == nil
		if complete && r.model.Shape.Review != nil {
			r.observeHeaders(tx, x, f, reason)
		}
		familiarShape = complete && f.Score.Unseen == 0 && !f.Alert
		// A confirmed field violation vetoes a credit from any other field.
		// Existing shape and site denials retain their reason codes.
		if complete && !f.Alert && (reason == "" || reason == requestprofile.AddedParameter) {
			field, support, err := r.model.Shape.Negotiation(v.RequestHeaders().Get("Accept-Encoding"), v.RequestHeaders().Get("Accept-Language"))
			if err != nil {
				return false
			}
			if field != "" {
				if r.enforcesShape() {
					v.TX().Set("tw_shape_block", []string{"1"})
				}
				v.TX().Set("tw_profile_reason", []string{"grammar_" + field})
				slog.Info("turing_wall header grammar", "mode", r.mode, "field", field, "fit", support.Fit, "calibration", support.Calibration)
				return r.enforcesShape()
			}
		}
		// Attribute only incremental profile blocks to the shape rule.
		// Legacy denials keep their original reason and CRS runs first.
		if f.Alert && (reason == "" || reason == requestprofile.AddedParameter) {
			if r.enforcesShape() {
				v.TX().Set("tw_shape_block", []string{"1"})
			}
			v.TX().Set("tw_profile_reason", []string{"shape_" + f.Reason})
			slog.Info("turing_wall shape match", "mode", r.mode, "field", f.Reason, "unseen", f.Score.Unseen, "cutoff", r.shape.Cutoff().Unseen, "contract", f.Score.Contract)
			return r.enforcesShape()
		}
	}
	if reason == "" {
		if complete && r.model.Version == requestprofile.CalibrationVersion && r.mode != "enforce" {
			r.reviewCapture(tx, x, familiarShape)
		}
		return false
	}
	v.TX().Set("tw_profile_reason", []string{reason})
	slog.Info("turing_wall request profile match", "mode", r.mode, "reason", reason)
	return r.mode != "shadow" && reason != requestprofile.AddedParameter
}

// Keep the original score and evidence. Only this transaction's interruption
// threshold can change. Legacy profile credits remain limited to one signal.
func (r *profileRule) reviewCapture(tx plugintypes.TransactionState, x requestprofile.Input, familiarShape bool) {
	v := tx.Variables()
	if v.RequestBodyLength().Get() != strconv.Itoa(len(x.Form)) {
		return
	}
	get := func(k string) string {
		if got := v.TX().Get(k); len(got) == 1 {
			return got[0]
		}
		return ""
	}
	if get("inbound_anomaly_score_threshold") != "5" {
		return
	}
	history, ok := tx.(interface{ MatchedRules() []types.MatchedRule })
	if !ok {
		return
	}
	score := get("inbound_anomaly_score_pl1")
	if r.mode == "context" && (score == "5" || score == "10") {
		risk, _ := strconv.Atoi(score)
		if r.reviewContext(tx, history.MatchedRules(), x.Method, risk) {
			return
		}
	}
	if score != "5" {
		return
	}
	id := r.model.Calibration.Familiar(history.MatchedRules(), x)
	if id == 0 && familiarShape {
		headerID, field := r.model.Shape.HeaderEvidence(history.MatchedRules(), x.Method)
		if headerID == 0 || len(v.RequestHeaders().Get("User-Agent")) > 1 || len(v.RequestHeaders().Get("Cookie")) > 1 {
			return
		}
		if r.enforcesShape() {
			v.TX().Set("inbound_anomaly_score_threshold", []string{"6"})
		}
		slog.Info("turing_wall header review", "mode", r.mode, "reason", "recurring_header_capture", "rule", headerID, "field", field, "risk", 5, "credit", 1, "unseen", 0)
		return
	}
	if id == 0 {
		return
	}
	if r.mode == "precision" || r.enforcesShape() {
		v.TX().Set("inbound_anomaly_score_threshold", []string{"6"})
	}
	slog.Info("turing_wall request profile alert", "mode", r.mode, "reason", "recurring_capture", "rule", id)
}

// The normal profile, complete body and shape checks have already passed.
// An unfamiliar header can veto a contextual credit, never grant one.
func (r *profileRule) reviewContext(tx plugintypes.TransactionState, matches []types.MatchedRule, method string, risk int) bool {
	v := tx.Variables()
	h := v.RequestHeaders()
	ua, language := h.Get("User-Agent"), h.Get("Accept-Language")
	if len(ua) > 1 || len(language) > 1 || len(h.Get("Cookie")) > 1 || len(h.Get("Accept-Encoding")) > 1 {
		return false
	}
	policy := r.model.Shape
	candidate, extension := policy.ConfirmedCollisions(matches, method, risk)
	if candidate.Rule == 0 {
		return false
	}
	_, n, complete := policy.Review.Novelty(ua, language)
	if !complete || n > policy.Review.Cutoff {
		return false
	}
	v.TX().Set("inbound_anomaly_score_threshold", []string{strconv.Itoa(risk + 1)})
	slog.Info("turing_wall calibrated collision", "mode", r.mode, "field", candidate.Field, "rule", candidate.Rule,
		"extension", extension, "risk", risk, "threshold", risk+1, "header_unseen", n, "header_cutoff", policy.Review.Cutoff)
	return true
}
