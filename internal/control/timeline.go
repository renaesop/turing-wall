package control

import (
	"bufio"
	"cmp"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/renaesop/turing-wall/internal/logs"
	"github.com/renaesop/turing-wall/internal/policy"
)

// Project onto the common fields of HTTP traces and normal splits. In
// particular, never synthesize a fingerprint that encodes a source label.
type requestMeta struct {
	TS     float64 `json:"ts"`
	Host   string  `json:"host"`
	Method string  `json:"method"`
	Path   string  `json:"path"`
	Status int     `json:"status"`
	normal bool
}

// Match the DuckDB partition, including busy routes that missed the shortlist.
func (r requestMeta) reviewKey(scopes map[logs.Key]string) logs.Key {
	k := logs.Key{Host: r.Host}
	if len(scopes) > 0 {
		k.Scope = fmt.Sprintf("%x", sha256.Sum256([]byte(r.Method+" "+policy.Template(r.Path))))
		k.Scope = scopes[k]
	}
	return k
}

type Counts struct {
	Trace  int `json:"trace"`
	Normal int `json:"normal"`
}

func (n *Counts) add(r requestMeta) {
	if r.normal {
		n.Normal++
	} else {
		n.Trace++
	}
}

type Candidate struct {
	Observation
	Counts
	FirstTraceDelayMS *int64 `json:"first_trace_delay_ms,omitempty"`
	TraceP50MS        *int64 `json:"trace_p50_ms,omitempty"`
	TraceP95MS        *int64 `json:"trace_p95_ms,omitempty"`
}

type WindowResult struct {
	End           int64 `json:"end"`
	WindowSeconds int64 `json:"window_seconds"`
	Counts
	Candidates []Candidate `json:"candidates"`
}

func readTrace(path string) ([]requestMeta, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var rows []requestMeta
	sc := bufio.NewScanner(f)
	sc.Buffer(nil, 1<<20)
	for sc.Scan() {
		var r requestMeta
		if json.Unmarshal(sc.Bytes(), &r) != nil || r.TS <= 0 || r.TS > 253402300799 || r.Host == "" || r.Method == "" || r.Status < 100 || r.Status > 599 || !strings.HasPrefix(r.Path, "/") {
			return nil, fmt.Errorf("invalid trace metadata at row %d", len(rows)+1)
		}
		r.Path, _, _ = strings.Cut(r.Path, "?")
		rows = append(rows, r)
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	if len(rows) == 0 {
		return nil, errors.New("empty trace")
	}
	slices.SortStableFunc(rows, chronological)
	return rows, nil
}

func chronological(a, b requestMeta) int { return cmp.Compare(a.TS, b.TS) }

func mix(trace []requestMeta, root, site string, width int64) ([]requestMeta, int64, error) {
	first, last := trace[0].TS, trace[len(trace)-1].TS
	start := int64(first) / width * width
	if !slices.ContainsFunc(trace, func(r requestMeta) bool { return r.Host == site }) {
		return nil, 0, errors.New("the background site must occur in the trace")
	}
	all := slices.Clone(trace)
	for _, split := range []struct {
		name     string
		training bool
	}{
		{"normalTrafficTraining.txt", true}, {"xml_train.txt", true},
		{"normalTrafficTest.txt", false}, {"xml_test.txt", false},
	} {
		methods, paths, err := logs.NormalSplit(root, split.name)
		if err != nil {
			return nil, 0, err
		}
		// No response or timestamp labels exist in these corpora. Spread
		// each split separately, preserving its order, and assume success.
		from, span := first, last-first
		if split.training {
			from, span = float64(start-7*logs.Day), 7*logs.Day
		}
		for i, path := range paths {
			ts := from + span*float64(i)/float64(len(paths))
			all = append(all, requestMeta{TS: ts, Host: site, Method: methods[i], Path: path, Status: 200, normal: true})
		}
	}
	slices.SortStableFunc(all, chronological)
	return all, start, nil
}

// Timeline runs in event time, without waiting for wall-clock gaps.
// No control state, gateway, sampler or webhook is opened.
func Timeline(cfg Config, traceFile, normalDir, site string, emit func(WindowResult) error) error {
	trace, err := readTrace(traceFile)
	if err != nil {
		return err
	}
	width, err := logs.WindowWidth(cfg.WindowSeconds)
	if err != nil {
		return err
	}
	rows, start, err := mix(trace, normalDir, site, width)
	if err != nil {
		return err
	}
	return replayWindows(cfg, rows, start, emit)
}

func replayWindows(cfg Config, rows []requestMeta, start int64, emit func(WindowResult) error) error {
	width, err := logs.WindowWidth(cfg.WindowSeconds)
	if err != nil {
		return err
	}
	dir, err := os.MkdirTemp("", "tw-timeline-*")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	cfg.LogDir = dir
	f, err := os.Create(filepath.Join(dir, "traffic.jsonl"))
	if err != nil {
		return err
	}
	defer f.Close()
	buf := bufio.NewWriter(f)
	enc := json.NewEncoder(buf)
	for end := start + width; len(rows) > 0; end += width {
		w := WindowResult{End: end, WindowSeconds: width, Candidates: []Candidate{}}
		var current []requestMeta
		// Materialize only the prefix available at this exclusive cutoff.
		for len(rows) > 0 && rows[0].TS < float64(end) {
			r := rows[0]
			rows = rows[1:]
			if err := enc.Encode(r); err != nil {
				return err
			}
			if r.TS < float64(end-width) {
				continue
			}
			w.Counts.add(r)
			current = append(current, r)
		}
		if err := buf.Flush(); err != nil {
			return err
		}
		if w.Trace+w.Normal > 0 {
			observations, err := Evaluate(cfg, end)
			if err != nil {
				return err
			}
			// Attribute the source only after every review in the window.
			counts := map[logs.Key]Counts{}
			times := map[logs.Key][]float64{}
			if len(observations) > 0 {
				for _, r := range current {
					k := r.reviewKey(observations[0].scopes)
					n := counts[k]
					n.add(r)
					counts[k] = n
					if !r.normal {
						times[k] = append(times[k], r.TS)
					}
				}
			}
			for _, o := range observations {
				x := Candidate{Observation: o, Counts: counts[o.key]}
				if x.Trace > 0 {
					// The earliest trace record has the longest wait.
					// Use nearest-rank quantiles on descending arrival times.
					delay := func(index int) *int64 {
						value := int64(math.Round((float64(end)-times[o.key][index])*1000)) + o.ReadyMS
						return &value
					}
					x.FirstTraceDelayMS = delay(0)
					x.TraceP50MS = delay(x.Trace / 2)
					x.TraceP95MS = delay(x.Trace / 20)
				}
				w.Candidates = append(w.Candidates, x)
			}
		}
		if err := emit(w); err != nil {
			return err
		}
	}
	return nil
}
