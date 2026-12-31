package requestprofile

import (
	"encoding/hex"
	"errors"
	"fmt"
	"iter"
	"net/url"
	"strings"

	"github.com/corazawaf/coraza/v3/types"
	"github.com/corazawaf/coraza/v3/types/variables"
)

// HeaderValues exists only while processing an approved sample. It is not a
// feature of Input, which is also used for overlap checks and logging.
type HeaderValues struct {
	AcceptEncoding []string `json:"accept_encoding,omitempty"`
	AcceptLanguage []string `json:"accept_language,omitempty"`
	Cookies        []string `json:"cookies,omitempty"`
	UserAgent      string   `json:"user_agent,omitempty"`
}

func cookieStream(src iter.Seq2[Input, []string]) iter.Seq2[Input, HeaderValues] {
	return func(yield func(Input, HeaderValues) bool) {
		for x, cookies := range src {
			if !yield(x, HeaderValues{Cookies: cookies}) {
				return
			}
		}
	}
}

// FitGatewayProfile optionally learns transaction-local header evidence. The second
// stream can confirm a supported signal, but cannot introduce a new one.
func FitGatewayProfile(fit, calibration iter.Seq2[Input, HeaderValues], headers bool) (*Profile, error) {
	t, err := NewTrainer(true)
	if err != nil {
		return nil, err
	}
	if headers {
		t.headerVotes = make(map[string]uint8)
		t.headerContexts = make(map[string]bool)
	}
	if _, err = fitShapes(fit, calibration, t); err != nil {
		return nil, err
	}
	signals := map[string]uint8{}
	for k, votes := range t.headerVotes {
		if votes == headerSupport {
			signals[k] = headerSupport
		}
	}
	if headers {
		t.model.Shape.Review = t.review.finish()
		t.model.Shape.Collisions = t.collisions.finish()
	}
	t.model.Shape.HeaderSignals = signals
	t.model.Shape.Encoding = t.encoding.confirmed()
	t.model.Shape.Language = t.language.confirmed()
	return t.Finish()
}

// Five distinct fit paths and two further paths from calibration. Repeats,
// changed argument values and a new header on the same path add no support.
const headerSupport = support + 2

func validHeaderSignals(signals map[string]uint8) bool {
	if len(signals) > maxFeatures {
		return false
	}
	for k, n := range signals {
		if len(k) != 32 || n != headerSupport {
			return false
		}
		if _, err := hex.DecodeString(k); err != nil {
			return false
		}
	}
	return true
}

func (t *Trainer) observeHeader(matches []types.MatchedRule, x Input, calibration bool) error {
	k, _, _ := headerKey(matches, x.Method)
	if k == "" {
		return nil
	}
	return t.voteHeader(k, x.Target, calibration)
}

// Remember overlap even after a signal has reached its fit quota. Never
// promote a sixth fit path replayed in the confirmation stream.
func (t *Trainer) voteHeader(k, target string, calibration bool) error {
	n := t.headerVotes[k]
	if calibration && n < support || n >= headerSupport {
		return nil
	}
	path, _, _ := strings.Cut(target, "?")
	clean, err := url.PathUnescape(path)
	if err != nil || !strings.HasPrefix(path, "/") || strings.ContainsAny(target, " \r\n") {
		return nil
	}
	context := digest(k + digest(clean))
	if t.headerContexts[context] {
		return nil
	}
	if len(t.headerContexts) >= maxFeatures {
		return errors.New("too many header contexts")
	}
	t.headerContexts[context] = true
	if calibration || n < support {
		t.headerVotes[k]++
	}
	return nil
}

// HeaderEvidence never authorizes a decision on its own. The caller verifies
// body coverage, the site contract, shape novelty and the exact CRS score.
func (s *ShapePolicy) HeaderEvidence(matches []types.MatchedRule, method string) (int, string) {
	if s == nil || len(s.HeaderSignals) == 0 {
		return 0, ""
	}
	key, id, scope := headerKey(matches, method)
	if key == "" || s.HeaderSignals[key] != headerSupport {
		return 0, ""
	}
	return id, scope
}

func headerKey(matches []types.MatchedRule, method string) (string, int, string) {
	var one types.MatchedRule
	for _, m := range matches {
		sev := m.Rule().Severity()
		if sev == types.RuleSeverityUnset || sev >= types.RuleSeverityInfo {
			continue
		}
		if one != nil || sev != types.RuleSeverityCritical || m.Rule().Version() != ruleset {
			return "", 0, ""
		}
		one = m
	}
	if one == nil || len(one.MatchedDatas()) != 1 {
		return "", 0, ""
	}
	d := one.MatchedDatas()[0]
	cap, ok := strings.CutPrefix(one.Data(), "Matched Data: ")
	if !ok || strings.Count(cap, " found within ") != 1 {
		return "", 0, ""
	}
	cap, _, _ = strings.Cut(cap, " found within ")
	id := one.Rule().ID()
	var scope string
	switch {
	case id == 913100 && d.Variable() == variables.RequestHeaders && strings.EqualFold(d.Key(), "User-Agent"):
		scope = "user_agent"
	case id == 930120 && d.Variable() == variables.RequestCookies:
		scope = "cookie_value"
	case id == 930120 && d.Variable() == variables.RequestCookiesNames:
		scope = "cookie_name"
	default:
		return "", 0, ""
	}
	return headerFingerprint(method, id, scope, cap, d.Value()), id, scope
}

// Bind the capture to the complete field grammar. Alphanumeric runs hide
// identifiers and versions. Preserve all punctuation and the capture position.
func headerFingerprint(method string, id int, scope, token, value string) string {
	if len(token) == 0 || len(token) > 128 || len(value) <= len(token) || len(value) > 2048 {
		return ""
	}
	agent := scope == "user_agent"
	if agent {
		if !strings.Contains(value, "/") || !strings.Contains(value, " ") {
			return ""
		}
	} else if !opaqueToken(value) || strings.ContainsAny(value, "/=") || strings.Contains(value, "..") {
		return ""
	}
	var shape strings.Builder
	for i := 0; i < len(value); i++ {
		b := value[i]
		if class(b) == 'a' || class(b) == '0' {
			if i == 0 || !alnum(value[i-1]) {
				shape.WriteByte('a')
			}
		} else {
			if agent && strings.IndexByte(" -._/();,:+", b) < 0 {
				return ""
			}
			shape.WriteByte(b)
		}
	}
	lower, tok := strings.ToLower(value), strings.ToLower(token)
	if strings.Count(lower, tok) != 1 {
		return ""
	}
	i := strings.Index(lower, tok)
	end := i + len(tok)
	if !agent && !(i > 0 && alnum(value[i-1]) || end < len(value) && alnum(value[end])) {
		return ""
	}
	return digest(fmt.Sprintf("header-v1/%s/%d/%s/%s/%t/%t/%s", digest(method), id, scope, digest(tok), i == 0, end == len(value), shape.String()))
}

func alnum(b byte) bool { return class(b) == 'a' || class(b) == '0' }
