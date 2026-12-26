package gateway

import (
	"bytes"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	defaults "github.com/corazawaf/coraza-coreruleset/coraza/v3"
	crs "github.com/corazawaf/coraza-coreruleset/crs/v4"
	"github.com/corazawaf/coraza/v3"
	"github.com/jcchavezs/mergefs"
	"github.com/renaesop/turing-wall/internal/requestprofile"
)

func TestCalibratedSignals(t *testing.T) {
	trainer, err := requestprofile.NewTrainer(true)
	if err != nil {
		t.Fatal(err)
	}
	for i := range 1000 {
		target := "/catalog/page"
		if i < 10 {
			target = "/catalog/list.dat"
		}
		if err = trainer.Observe(requestprofile.Input{Method: "GET", Target: target}); err != nil {
			t.Fatal(err)
		}
	}
	p, err := trainer.Finish()
	if err != nil {
		t.Fatal(err)
	}
	if len(p.Calibration.Signals) == 0 {
		t.Fatal("missing calibrated capture")
	}
	var b bytes.Buffer
	if err = p.Write(&b); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(b.String(), ".dat") {
		t.Fatal("capture persisted in clear text")
	}
	file := filepath.Join(t.TempDir(), "trained")
	if err = os.WriteFile(file, b.Bytes(), 0600); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile("Caddyfile")
	if err != nil {
		t.Fatal(err)
	}
	for _, mode := range []string{"enforce", "precision", "shadow"} {
		conf := strings.NewReplacer("{$TW_PROFILE_MODE:shadow}", mode, "{$TW_PROFILE_FILE:off}", file, "{$TW_FORM_CHARSET:utf-8}", "utf-8", "{$TW_ALLOW_PUT:0}", "0").Replace(strings.Split(string(raw), string(rune(96)))[1])
		waf, err := coraza.NewWAF(coraza.NewWAFConfig().WithRootFS(mergefs.Merge(crs.FS, defaults.FS)).WithDirectives(conf))
		if err != nil {
			t.Fatal(err)
		}
		for _, c := range []struct {
			method, target string
			block          bool
		}{
			{"GET", "/catalog/list.dat", mode != "precision"},
			{"GET", "/catalog/list.ini", true},
			{"DELETE", "/catalog/list.dat", true},
			{"GET", "/bad%zz.dat", true},
			{"GET", "/catalog/list.dat?x=%FF", true},
			{"GET", "/catalog/page", false},
		} {
			tx := waf.NewTransaction()
			tx.ProcessConnection("192.0.2.1", 10000, "", 0)
			tx.ProcessURI(c.target, c.method, "HTTP/1.1")
			tx.AddRequestHeader("Host", "site.example")
			tx.AddRequestHeader("User-Agent", "GatewayTests")
			tx.AddRequestHeader("Accept", "*/*")
			hit := tx.ProcessRequestHeaders()
			if hit == nil {
				hit, err = tx.ProcessRequestBody()
				if err != nil {
					t.Fatal(err)
				}
			}
			if (hit != nil) != c.block {
				t.Errorf("%s %v: hit %v", mode, c, hit)
			}
			tx.Close()
		}
	}
}

// A ruleset update must never silently omit or reorder packaged rules.
func TestCRSCoverage(t *testing.T) {
	file, err := os.ReadFile("Caddyfile")
	if err != nil {
		t.Fatal(err)
	}
	want, err := fs.Glob(crs.FS, "@owasp_crs/*.conf")
	if err != nil || len(want) == 0 {
		t.Fatal("missing pinned CRS", err)
	}
	var got []string
	for line := range strings.SplitSeq(string(file), "\n") {
		if pattern, ok := strings.CutPrefix(strings.TrimSpace(line), "Include "); ok && strings.HasPrefix(pattern, "@owasp_crs/") {
			files, err := fs.Glob(crs.FS, pattern)
			if err != nil || len(files) == 0 {
				t.Fatal(pattern, err)
			}
			got = append(got, files...)
		}
	}
	if !slices.Equal(got, want) {
		t.Fatalf("CRS file sequence mismatch: %v vs %v", got, want)
	}
}
