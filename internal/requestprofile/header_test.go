package requestprofile

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

func TestHeaderSupportNeedsIndependentConfirmation(t *testing.T) {
	trainer := &Trainer{headerVotes: map[string]uint8{}, headerContexts: map[string]bool{}}
	vote := func(k, path string, calibration bool) {
		t.Helper()
		if err := trainer.voteHeader(k, path, calibration); err != nil {
			t.Fatal(err)
		}
	}
	for i := range 100 {
		vote("a", fmt.Sprintf("/one?q=%d", i), false)
		vote("b", fmt.Sprintf("/test%d", i), true)
	}
	if trainer.headerVotes["a"] != 1 || trainer.headerVotes["b"] != 0 {
		t.Fatal("repetition or calibration introduced support")
	}
	for i := range 6 {
		vote("a", fmt.Sprintf("/p%d", i), false)
	}
	vote("a", "/p5", true)
	vote("a", "/%70%35", true)
	vote("a", "/broken%xx", true)
	vote("a", "/new1", true)
	vote("a", "/new1?q=changed", true)
	if trainer.headerVotes["a"] != support+1 {
		t.Fatal("overlap counted as independent confirmation")
	}
	vote("a", "/new2", true)
	if trainer.headerVotes["a"] != headerSupport {
		t.Fatal("missing independent confirmation")
	}
}

func TestHeaderFingerprintBoundaries(t *testing.T) {
	cookie := func(v string) string { return headerFingerprint("GET", 930120, "cookie_value", "web.config", v) }
	key := cookie("itemweb.config2")
	if len(key) != 32 || cookie("userweb.config7") != key {
		t.Fatal("did not generalize across unrelated identifiers")
	}
	for _, v := range []string{"web.config", "../web.config", "aweb.config%20", "aweb.config\n", "web.config/web.config", "aweb.configweb.config", strings.Repeat("x", 2049) + "web.config"} {
		if cookie(v) != "" {
			t.Fatal("ambiguous or structured value received a credit")
		}
	}
	for _, other := range []string{
		headerFingerprint("POST", 930120, "cookie_value", "web.config", "itemweb.config2"),
		headerFingerprint("GET", 930120, "cookie_name", "web.config", "itemweb.config2"),
		cookie("itemweb.config-2"),
	} {
		if other == key {
			t.Fatal("cross-context reuse")
		}
	}
	if headerFingerprint("GET", 913100, "user_agent", "review", "Review/1.2 (Local)") == "" {
		t.Fatal("agent grammar not recognized")
	}
	for _, ua := range []string{"Review", "Review/1.2", "Review/1.2 (Local)\r", "Review/1.2 (Review)", "Review/1.2 <Local>"} {
		if headerFingerprint("GET", 913100, "user_agent", "review", ua) != "" {
			t.Fatal("unexpected agent credit")
		}
	}
}

func TestHeaderProfileValidation(t *testing.T) {
	p, err := FitGatewayShapes(normalShapes(1000), normalShapes(1000))
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range []map[string]uint8{{"invalid": headerSupport}, {digest("capture"): support}, {strings.Repeat("z", 32): headerSupport}} {
		p.Shape.HeaderSignals = s
		var b bytes.Buffer
		if err := json.NewEncoder(&b).Encode(p); err != nil {
			t.Fatal(err)
		}
		if _, e := Read(&b); e == nil {
			t.Fatal("accepted corrupt header evidence")
		}
	}
}
