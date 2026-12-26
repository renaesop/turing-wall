package gateway

import (
	"errors"
	"log/slog"
	"os"
	"strings"

	"github.com/corazawaf/coraza/v3/experimental/plugins"
	"github.com/corazawaf/coraza/v3/experimental/plugins/plugintypes"
	"github.com/renaesop/turing-wall/internal/requestprofile"
)

func init() { plugins.RegisterOperator("twProfile", newProfileRule) }

type profileRule struct {
	model *requestprofile.Profile
	mode  string
}

func newProfileRule(options plugintypes.OperatorOptions) (plugintypes.Operator, error) {
	mode, path, ok := strings.Cut(options.Arguments, " ")
	if !ok || path == "" || (mode != "shadow" && mode != "enforce") {
		return nil, errors.New("expected shadow or enforce and a profile path")
	}
	rule := &profileRule{mode: mode}
	if path == "off" {
		if mode == "enforce" {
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
	return rule, nil
}

// Run after CRS on the same buffered transaction. Do not read the HTTP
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
	reason := r.model.Match(x)
	if reason == "" {
		return false
	}
	v.TX().Set("tw_profile_reason", []string{reason})
	slog.Info("turing_wall request profile match", "mode", r.mode, "reason", reason)
	return r.mode == "enforce"
}
