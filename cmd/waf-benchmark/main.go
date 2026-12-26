// Command waf-benchmark measures in-process request interruptions on pinned
// corpora. It never starts a proxy or replays a request against a server.
package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"

	defaults "github.com/corazawaf/coraza-coreruleset/coraza/v3"
	crs "github.com/corazawaf/coraza-coreruleset/crs/v4"
	"github.com/corazawaf/coraza/v3"
	"github.com/jcchavezs/mergefs"
	_ "github.com/renaesop/turing-wall/gateway"
	"github.com/renaesop/turing-wall/internal/benchdata"
	"github.com/renaesop/turing-wall/internal/requestprofile"
)

type dataset struct {
	train string
	tests []string
}

var datasets = map[string]dataset{
	"csic": {"normalTrafficTraining.txt", []string{"normalTrafficTest.txt", "anomalousTrafficTest.txt"}},
	"ecml": {"xml_train.txt", []string{"xml_test.txt"}},
}

type counts struct {
	Total   int     `json:"total"`
	Base    int     `json:"base_blocked"`
	Added   int     `json:"profile_only"`
	Blocked int     `json:"blocked"`
	Rate    float64 `json:"blocked_fraction"`
}
type report map[string]map[string]*counts

func (r report) add(track, label string, id int) {
	if r[track] == nil {
		r[track] = map[string]*counts{}
	}
	if r[track][label] == nil {
		r[track][label] = &counts{}
	}
	c := r[track][label]
	c.Total++
	if id != 0 {
		c.Blocked++
		if id == 10008 {
			c.Added++
		} else {
			c.Base++
		}
	}
	c.Rate = float64(c.Blocked) / float64(c.Total)
}

func build(rows []record, charset, put string) (coraza.WAF, error) {
	p := requestprofile.New()
	for _, r := range rows {
		if r.label != "Valid" {
			return nil, errors.New("non-normal record in training split")
		}
		if err := p.Observe(r.input()); err != nil {
			return nil, err
		}
	}
	temp, err := os.MkdirTemp("", "tw-profile-*")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(temp)
	var buf bytes.Buffer
	if err = p.Write(&buf); err != nil {
		return nil, err
	}
	path := filepath.Join(temp, "site.profile")
	if err = os.WriteFile(path, buf.Bytes(), 0600); err != nil {
		return nil, err
	}
	raw, err := os.ReadFile("gateway/Caddyfile")
	if err != nil {
		return nil, err
	}
	pieces := strings.Split(string(raw), string(rune(96)))
	if len(pieces) != 3 || !strings.Contains(pieces[1], "@twProfile") {
		return nil, errors.New("expected gateway CRS directives")
	}
	conf := strings.NewReplacer("{$TW_ALLOW_PUT:0}", put, "{$TW_FORM_CHARSET:utf-8}", charset, "{$TW_PROFILE_MODE:shadow}", "enforce", "{$TW_PROFILE_FILE:off}", path).Replace(pieces[1])
	return coraza.NewWAF(coraza.NewWAFConfig().WithRootFS(mergefs.Merge(crs.FS, defaults.FS)).WithDirectives(conf))
}

func inspect(waf coraza.WAF, r record, uniform bool) (int, error) {
	tx := waf.NewTransaction()
	defer tx.Close()
	tx.ProcessConnection("192.0.2.1", 10000, "", 0)
	tx.ProcessURI(r.target, r.method, r.proto)
	h := r.headers
	if uniform {
		h = r.uniform()
	}
	for key, values := range h {
		if key == "Host" {
			continue
		}
		for _, v := range values {
			tx.AddRequestHeader(key, v)
		}
	}
	if host := h.Get("Host"); host != "" {
		tx.AddRequestHeader("Host", host)
		tx.SetServerName(host)
	}
	if hit := tx.ProcessRequestHeaders(); hit != nil {
		return hit.RuleID, nil
	}
	if tx.IsRequestBodyAccessible() && r.body != "" {
		hit, _, err := tx.WriteRequestBody([]byte(r.body))
		if err != nil {
			return 0, err
		}
		if hit != nil {
			return hit.RuleID, nil
		}
	}
	hit, err := tx.ProcessRequestBody()
	if err != nil {
		return 0, err
	}
	if hit != nil {
		return hit.RuleID, nil
	}
	return 0, nil
}

func score(waf coraza.WAF, rows []record, out report) error {
	type result struct {
		source, uniform int
		err             error
	}
	results := make([]result, len(rows))
	var wg sync.WaitGroup
	workers := min(runtime.GOMAXPROCS(0), 4)
	for i := 0; i < workers; i++ {
		wg.Go(func() {
			for index := i; index < len(rows); index += workers {
				one := &results[index]
				one.source, one.err = inspect(waf, rows[index], false)
				if one.err == nil {
					one.uniform, one.err = inspect(waf, rows[index], true)
				}
			}
		})
	}
	wg.Wait()
	for i, res := range results {
		if res.err != nil {
			return fmt.Errorf("WAF failed on record %d", i+1)
		}
		label := rows[i].label
		out.add("source", label, res.source)
		out.add("uniform", label, res.uniform)
		if label != "Valid" {
			out.add("source", "all_anomalies", res.source)
			out.add("uniform", "all_anomalies", res.uniform)
		}
	}
	return nil
}

func run(root, which, charset, put string) error {
	if _, ok := datasets[which]; !ok && which != "all" || root == "" || charset != "utf-8" && charset != "iso-8859-1" {
		return errors.New("invalid benchmark directory, selection or charset")
	}
	reports := map[string]report{}
	for _, name := range []string{"csic", "ecml"} {
		if name != which && which != "all" {
			continue
		}
		ds := datasets[name]
		train, err := readSplit(root, ds.train)
		if err != nil {
			return err
		}
		waf, err := build(train, charset, put)
		if err != nil {
			return err
		}
		result := report{}
		for _, test := range ds.tests {
			rows, err := readSplit(root, test)
			if err != nil {
				return err
			}
			if err = score(waf, rows, result); err != nil {
				return err
			}
		}
		reports[name] = result
	}
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	return enc.Encode(map[string]any{"revision": benchdata.Revision, "allow_put": put == "1", "form_charset": charset, "held_out": reports})
}

func main() {
	dir := flag.String("waf-dir", "", "local pinned WAF splits")
	which := flag.String("dataset", "all", "csic, ecml or all")
	charset := flag.String("form-charset", "utf-8", "utf-8 or iso-8859-1")
	allow := flag.Bool("allow-put", false, "evaluate the site with PUT enabled")
	flag.Parse()
	if flag.NArg() != 0 {
		flag.Usage()
		os.Exit(2)
	}
	put := "0"
	if *allow {
		put = "1"
	}
	slog.SetDefault(slog.New(slog.DiscardHandler))
	if err := run(*dir, *which, *charset, put); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
