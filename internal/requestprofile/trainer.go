package requestprofile

import (
	"errors"
	"strconv"

	defaults "github.com/corazawaf/coraza-coreruleset/coraza/v3"
	crs "github.com/corazawaf/coraza-coreruleset/crs/v4"
	"github.com/corazawaf/coraza/v3"
	"github.com/jcchavezs/mergefs"
)

// Trainer runs a local copy of the pinned CRS. Only operator-approved
// normal inputs belong here. There is no online feedback from the gateway.
type Trainer struct {
	model *Profile
	waf   coraza.WAF
}

func NewTrainer(precision bool) (*Trainer, error) {
	t := &Trainer{model: New()}
	if !precision {
		return t, nil
	}
	waf, err := coraza.NewWAF(coraza.NewWAFConfig().WithRootFS(mergefs.Merge(crs.FS, defaults.FS)).WithDirectives(`
 Include @coraza.conf-recommended
 Include @crs-setup.conf.example
 Include @owasp_crs/*.conf
 SecRuleEngine On
 SecAuditEngine Off
 SecResponseBodyAccess Off
 `))
	if err != nil {
		return nil, err
	}
	t.waf = waf
	t.model.Version = 2
	t.model.Calibration = &Calibration{Ruleset: ruleset, Patterns: map[uint64]bool{}, Signals: map[string]uint8{}}
	return t, nil
}

func (t *Trainer) Observe(x Input) error {
	if err := t.model.Observe(x); err != nil || t.waf == nil {
		return err
	}
	tx := t.waf.NewTransaction()
	defer tx.Close()
	tx.ProcessConnection("192.0.2.1", 10000, "", 0)
	tx.ProcessURI(x.Target, x.Method, "HTTP/1.1")
	tx.AddRequestHeader("Host", "training.invalid")
	tx.SetServerName("training.invalid")
	tx.AddRequestHeader("User-Agent", "ProfileTrainer/1.0")
	tx.AddRequestHeader("Accept", "*/*")
	if x.Form != "" {
		tx.AddRequestHeader("Content-Type", "application/x-www-form-urlencoded")
		tx.AddRequestHeader("Content-Length", strconv.Itoa(len(x.Form)))
	}
	if tx.ProcessRequestHeaders() != nil {
		return nil
	}
	if x.Form != "" {
		hit, _, err := tx.WriteRequestBody([]byte(x.Form))
		if err != nil || hit != nil {
			return errors.New("cannot inspect training form")
		}
	}
	if _, err := tx.ProcessRequestBody(); err != nil {
		return errors.New("cannot inspect training request")
	}
	// Each request can contribute at most one vote per capture.
	seen := map[string]bool{}
	signals := t.model.Calibration.Signals
	for _, m := range tx.MatchedRules() {
		if m.Rule().ID() < 920000 || m.Rule().ID() > 932260 {
			continue
		}
		k := signal(m)
		if k == "" || seen[k] || signals[k] >= support {
			continue
		}
		seen[k] = true
		signals[k]++
		if len(signals) > maxFeatures {
			return errors.New("too many distinct CRS signals")
		}
	}
	return nil
}

func (t *Trainer) Finish() (*Profile, error) {
	if err := t.model.Finish(); err != nil {
		return nil, err
	}
	if c := t.model.Calibration; c != nil {
		for k, count := range c.Signals {
			if count < support {
				delete(c.Signals, k)
			}
		}
	}
	return t.model, nil
}
