package policy

import (
	"strings"
	"testing"
)

func TestReject(t *testing.T) {
	const rule = `ja4=="a" && path.startsWith("/api/")`
	for _, text := range []string{`client_ip == "10.0.0.1"`, `path.startsWith("/")`, `ja4=="a" && path.matches(".+")`, rule + " || true", rule + ` && asn=="1"`, rule + " && asn==0", rule + ` && headers=="a"`, rule + ` && path.contains("")`, rule + ` && host=="other.test"`, rule + " // comment", rule + " && asn==4294967296", rule + strings.Repeat(" && asn==1", 8)} {
		if _, err := Parse(text, "site.test", nil); err == nil {
			t.Error(text)
		}
	}
}

func TestMapping(t *testing.T) {
	if Template("/u/12/61b7cdaa-3277-4f57-bfa2-927f182b9897/abcd1111222233334455/a@b.com?x=1") != "/u/:id/:uuid/:hash/:id" {
		t.Fatal("route normalization")
	}
	m := NewMapping()
	masked := m.Path("/api/private_name%/42?x=5")
	if strings.Contains(masked, "private_name") {
		t.Fatal("mask")
	}
	r, err := Parse("host == '"+m.Alias("host", "site")+"' && ja4=='abc' && path_template.contains('"+masked+"')", "site", m)
	if err != nil {
		t.Fatal(err)
	}
	q, args := r.SQL(false)
	if strings.Contains(q, "private_name") || args[len(args)-1] != "/api/private_name%/:id" {
		t.Fatal(q, args)
	}
	again, err := Parse(r.Expression, "site", nil)
	if err != nil || again.Expression != r.Expression {
		t.Fatal(err)
	}
}
