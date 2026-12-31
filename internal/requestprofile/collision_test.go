package requestprofile

import (
	"fmt"
	"testing"

	"github.com/corazawaf/coraza/v3/types"
	"github.com/corazawaf/coraza/v3/types/variables"
)

func TestCollisionNeedsNewPathsAndMethodEvidence(t *testing.T) {
	var f collisionFit
	key := digest("field")
	for i := range 8 {
		f.vote(key, "GET", fmt.Sprintf("/p%d", i), false)
	}
	f.vote(key, "POST", "/p1", false)
	f.vote(key, "POST", "/p1?a=2", false)
	f.vote(key, "GET", "/%707", true)
	f.vote(key, "GET", "/p7?a=1", true)
	f.vote(key, "GET", "/bad%zz", true)
	f.vote(key, "GET", "/p8", true)
	for i := range 10 {
		f.vote(digest("only calibration"), "GET", fmt.Sprintf("/p%d", i), true)
	}
	if len(f.finish()) != 0 {
		t.Fatal("reuse or calibration alone generated evidence")
	}
	f.vote(key, "POST", "/p9", true)
	got := f.finish()
	if len(got) != 1 || got[digest(key+digest("GET"))] != headerSupport {
		t.Fatal("wrong method support")
	}
	f.disabled = true
	if len(f.finish()) != 0 {
		t.Fatal("incomplete fit returned evidence")
	}
}

type evidenceRule struct {
	types.RuleMetadata
	id int
}

func (r evidenceRule) ID() int                      { return r.id }
func (r evidenceRule) Version() string              { return ruleset }
func (r evidenceRule) Severity() types.RuleSeverity { return types.RuleSeverityCritical }

type evidenceData struct {
	types.MatchData
	field variables.RuleVariable
	value string
}

func (d evidenceData) Variable() variables.RuleVariable { return d.field }
func (d evidenceData) Key() string                      { return "tag" }
func (d evidenceData) Value() string                    { return d.value }

type evidenceMatch struct {
	types.MatchedRule
	id      int
	data    []types.MatchData
	capture string
}

func (m evidenceMatch) Rule() types.RuleMetadata        { return evidenceRule{id: m.id} }
func (m evidenceMatch) MatchedDatas() []types.MatchData { return m.data }
func (m evidenceMatch) Data() string                    { return m.capture }

func TestContextRequiresCompleteScoreExplanation(t *testing.T) {
	cookie := func(id int, token, value string) evidenceMatch {
		return evidenceMatch{id: id, capture: "Matched Data: " + token + " found within REQUEST_COOKIES:tag", data: []types.MatchData{evidenceData{field: variables.RequestCookies, value: value}}}
	}
	c := cookie(930120, "marker", "pre.marker.post")
	ext := evidenceMatch{id: 920440, capture: ".sample", data: []types.MatchData{evidenceData{field: variables.RequestBasename, value: "item.sample"}, evidenceData{field: variables.TX}}}
	lit := cookie(932250, "Literal", "Literal")
	p := ShapePolicy{CookieFit: minSamples, Collisions: map[string]uint8{}}
	for _, m := range []types.MatchedRule{c, ext, lit} {
		key, _ := collisionKey(m)
		if key == "" {
			t.Fatal("invalid fixture")
		}
		p.Collisions[digest(key+digest("GET"))] = headerSupport
	}
	check := func(allow bool, score int, mm ...types.MatchedRule) {
		t.Helper()
		hit, pair := p.ConfirmedCollisions(mm, "GET", score)
		if (hit.Rule != 0) != allow || pair != (allow && score == 10) {
			t.Fatalf("score %d got %+v paired %v", score, hit, pair)
		}
		if h, _ := p.ConfirmedCollisions(mm, "POST", score); h.Rule != 0 {
			t.Fatal("method transferred")
		}
	}
	check(true, 5, c)
	check(true, 5, lit)
	check(true, 10, ext, c)
	check(true, 10, c, ext)
	check(false, 5, ext)
	check(false, 5, ext, c)
	check(false, 10, c)
	check(false, 10, c, lit)
	check(false, 15, ext, c, lit)
	check(false, 5, c, c)
	check(false, 5, c, cookie(999999, "other", "other"))
	check(false, 5, cookie(932250, "Literal", "Literal2"))
	check(false, 5, cookie(932250, "literal", "literal"))
	for _, v := range []string{"marker", "prefix/marker", "prefix/marker/more", "<marker>", "marker.marker", "missing", "..marker"} {
		check(false, 5, cookie(930120, "marker", v))
	}
	multiple := c
	multiple.data = []types.MatchData{c.data[0], c.data[0]}
	check(false, 5, multiple)
	k, _ := collisionKey(ext)
	delete(p.Collisions, digest(k+digest("GET")))
	check(false, 10, c, ext)
	p.CookieFit = 0
	check(false, 5, c)
}
