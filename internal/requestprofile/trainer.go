package requestprofile

import (
	"errors"
	"slices"
	"strconv"
	"strings"

	defaults "github.com/corazawaf/coraza-coreruleset/coraza/v3"
	crs "github.com/corazawaf/coraza-coreruleset/crs/v4"
	"github.com/corazawaf/coraza/v3"
	"github.com/corazawaf/coraza/v3/types/variables"
	"github.com/jcchavezs/mergefs"
)

// Trainer runs a local copy of the pinned CRS. Only operator-approved
// normal inputs belong here. There is no online feedback from the gateway.
type Trainer struct {
	collisions         collisionFit
	review             reviewFit
	encoding, language grammarFit
	model              *Profile
	waf                coraza.WAF
	votes              map[string]*contexts
	headerVotes        map[string]uint8
	headerContexts     map[string]bool
}

// Count independent paths and, for argument captures, independent names.
// Duplicating a record or varying values on one route gives no extra votes.
// These bounded sets exist only during training.
type contexts struct {
	paths, names []string
}

func distinct(set []string, key string) []string {
	if len(set) < support && !slices.Contains(set, key) {
		return append(set, key)
	}
	return set
}

func (v *contexts) observe(path, name string) int {
	v.paths = distinct(v.paths, digest(path))
	if name == "" {
		return len(v.paths)
	}
	v.names = distinct(v.names, digest(name))
	return min(len(v.paths), len(v.names))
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
	t.model.Version = CalibrationVersion
	t.votes = make(map[string]*contexts)
	t.model.Calibration = &Calibration{Ruleset: ruleset, Patterns: map[uint64]bool{}, Signals: map[string]uint8{}}
	return t, nil
}

func (t *Trainer) Observe(x Input) error {
	return t.observe(x, HeaderValues{}, false)
}
func (t *Trainer) observe(x Input, h HeaderValues, calibration bool) error {
	if err := t.model.Observe(x); err != nil || t.waf == nil {
		return err
	}
	tx := t.waf.NewTransaction()
	defer tx.Close()
	tx.ProcessConnection("192.0.2.1", 10000, "", 0)
	tx.ProcessURI(x.Target, x.Method, "HTTP/1.1")
	tx.AddRequestHeader("Host", "training.invalid")
	tx.SetServerName("training.invalid")
	if t.headerVotes != nil {
		t.review.observe(x, h, calibration)
		if len(h.AcceptEncoding)+len(h.AcceptLanguage) > 0 {
			key := digest(digest(x.Method) + digest(x.Target) + digest(x.Form))
			if err := t.encoding.observe(key, h.AcceptEncoding, codingToken, calibration); err != nil {
				return err
			}
			if err := t.language.observe(key, h.AcceptLanguage, languageRange, calibration); err != nil {
				return err
			}
		}
		if len(h.UserAgent) > maxBytes || strings.ContainsAny(h.UserAgent, "\r\n\x00") {
			return ErrShapeInput
		}
		if h.UserAgent != "" {
			tx.AddRequestHeader("User-Agent", h.UserAgent)
		}
		remaining := maxBytes
		for _, c := range h.Cookies {
			remaining -= len(c) + 1
			if remaining < 0 || strings.ContainsAny(c, "\r\n\x00") {
				return ErrShapeInput
			}
			tx.AddRequestHeader("Cookie", c)
		}
	} else {
		tx.AddRequestHeader("User-Agent", "ProfileTrainer/1.0")
	}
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
	if t.headerVotes != nil {
		t.collisions.observe(tx.MatchedRules(), x, calibration)
		if err := t.observeHeader(tx.MatchedRules(), x, calibration); err != nil {
			return err
		}
	}
	// File signals need independent paths. Replaying one file, even with
	// varying arguments, must never lower its CRS threshold.
	path, _, _ := strings.Cut(x.Target, "?")
	signals := t.model.Calibration.Signals
	for _, m := range tx.MatchedRules() {
		if m.Rule().ID() < 920000 || m.Rule().ID() > 932260 {
			continue
		}
		k := signal(m, x)
		if k == "" || signals[k] >= support {
			continue
		}
		data := m.MatchedDatas()[0]
		name := ""
		if data.Variable() == variables.Args || data.Variable() == variables.ArgsNames {
			name = data.Key()
		}
		if t.votes[k] == nil {
			t.votes[k] = &contexts{}
		}
		signals[k] = uint8(t.votes[k].observe(path, name))
		if signals[k] == support {
			delete(t.votes, k)
		}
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
