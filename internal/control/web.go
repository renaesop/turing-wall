package control

import (
	"bytes"
	"crypto/subtle"
	"embed"
	"encoding/base64"
	"errors"
	"fmt"
	"html/template"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/renaesop/turing-wall/internal/logs"
)

//go:embed index.html static/*
var assets embed.FS
var pages = []struct{ Slug, Title, Icon string }{
	{"overview", "Overview", "M3 3h7v7H3z M14 3h7v7h-7z M3 14h7v7H3z M14 14h7v7h-7z"},
	{"triage", "Event review", "M4 5h16v14H4z M8 10l3 3 5-5 M8 16h8"},
	{"rules", "Temporary rules", "M12 2l8 3v7q0 6-8 10-8-4-8-10V5z M9 12l2 2 4-5"},
	{"profile", "Site profiles", "M4 18V9 M10 18V4 M16 18v-6 M22 18V7"},
}

type point struct {
	Label                string
	Hour, Clusters, Hits int64
}
type view struct {
	Headers                           HeaderBatch
	LogOnly, NGINX                    bool
	Page, Title, Mode                 string
	Good, Ready, Approve, Model, Hold bool
	Last, Clusters, Hits, Peak        int64
	Days, Total                       int
	Chart                             []point
	Events, Recent                    []Event
	Current                           *Event
	Rules                             []Rule
	Benign                            []logs.Fingerprint
	Routes                            []logs.Route
	Audit                             []Audit
}

var ui = template.Must(template.New("index.html").Funcs(template.FuncMap{
	"stamp": func(t int64) string {
		if t == 0 {
			return "—"
		}
		return time.Unix(t, 0).UTC().Format("Jan 02 15:04")
	},
	"pct": func(v float64) string { return fmt.Sprintf("%.2f%%", 100*v) },
	"rate": func(n, d int64) string {
		if d == 0 {
			return "Unavailable"
		}
		return fmt.Sprintf("%.4f%%", 100*float64(n)/float64(d))
	},
	"height": func(v, peak int64) int64 { return 100 * v / peak },
	"tag":    tag, "pages": func() any { return pages }, "upper": strings.ToUpper,
}).ParseFS(assets, "index.html"))
var missing = errors.New("not found")

func (c *Control) page(slug, id string, now int64) (v view, err error) {
	if slug == "" {
		slug = "overview"
	}
	v.Page = slug
	if slug == "overview" {
		v.Headers, err = get(c, "header_review", HeaderBatch{})
		if err != nil {
			return v, err
		}
		if v.Headers.End < now-14*logs.Day {
			v.Headers = HeaderBatch{}
		}
	}
	v.Total = c.cfg.Days
	v.Model = c.cfg.ModelURL != ""
	for _, p := range pages {
		if slug == p.Slug {
			v.Title = p.Title
		}
	}
	if v.Title == "" {
		return v, missing
	}
	p, err := get(c, "profile", logs.Profile{})
	if err != nil {
		return v, err
	}
	v.Hold, err = get(c, "hold", false)
	if err != nil {
		return v, err
	}
	v.LogOnly = c.cfg.Gateway == NginxLog
	v.NGINX = v.LogOnly || c.cfg.Gateway == NginxAuth
	v.Mode = c.mode(p, "", now)
	v.Ready = c.ready(p, "", now)
	gateway, err := get(c, "gateway", Gateway{})
	if err != nil {
		return v, err
	}
	v.Good = !v.LogOnly && gateway.OK && now-gateway.TS < 90
	v.Last, err = get(c, "last_scan", int64(0))
	if err != nil {
		return
	}
	v.Rules, err = c.rules()
	if err != nil || slug == "rules" {
		return
	}
	if slug == "profile" {
		v.Routes = p.Routes
		var set map[logs.Key]logs.Fingerprint
		set, err = c.benign(p)
		for _, g := range set {
			v.Benign = append(v.Benign, g)
		}
		slices.SortFunc(v.Benign, func(a, b logs.Fingerprint) int { return strings.Compare(tag(a.Key), tag(b.Key)) })
		return
	}
	v.Events, err = c.events("")
	if err != nil {
		return
	}
	if slug == "triage" {
		if id != "" {
			es, e := c.events(id)
			if e != nil {
				return v, e
			}
			if len(es) == 0 {
				return v, missing
			}
			v.Current = &es[0]
		} else if len(v.Events) > 0 {
			v.Current = &v.Events[0]
		}
		if e := v.Current; e != nil {
			v.Approve = e.CanChallenge() && e.Status == "pending" && e.Replay != nil && e.Replay.Passed && now >= e.TS && now-e.TS <= 1200 && c.mode(p, e.Group.Host, now) != "shadow"
		}
		return
	}
	v.Recent = v.Events[:min(4, len(v.Events))]
	for _, s := range p.Sites {
		v.Days = min(v.Total, max(v.Days, s.Days))
	}
	trends, err := get(c, "trends", []logs.Trend{})
	if err != nil {
		return v, err
	}
	counts := map[int64]int64{}
	rows, err := c.db.Query("SELECT ts/3600,count(*) FROM events WHERE ts>=? GROUP BY 1", now-logs.Day)
	if err != nil {
		return v, err
	}
	defer rows.Close()
	for rows.Next() {
		var h, n int64
		if err = rows.Scan(&h, &n); err != nil {
			return
		}
		counts[h] = n
		v.Clusters += n
	}
	if err = rows.Err(); err != nil {
		return
	}
	rows.Close()
	v.Peak = 1
	for i := range int64(24) {
		h := now/3600 - 23 + i
		pt := point{Hour: h % 24, Clusters: counts[h]}
		if i%3 == 0 {
			pt.Label = fmt.Sprintf("%02d", pt.Hour)
		}
		for _, t := range trends {
			if t.Hour == h {
				pt.Hits = t.Challenges + t.Blocks
			}
		}
		v.Peak = max(v.Peak, pt.Clusters, pt.Hits)
		v.Hits += pt.Hits
		v.Chart = append(v.Chart, pt)
	}
	rows, err = c.db.Query("SELECT ts,operation,target FROM audit ORDER BY rowid DESC LIMIT 5")
	if err != nil {
		return v, err
	}
	defer rows.Close()
	for rows.Next() {
		var a Audit
		if err = rows.Scan(&a.TS, &a.Operation, &a.Target); err != nil {
			return
		}
		v.Audit = append(v.Audit, a)
	}
	return v, rows.Err()
}

func (c *Control) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintln(w, `{"ok":true}`)
	})
	mux.Handle("GET /static/", http.FileServerFS(assets))
	mux.HandleFunc("POST /actions/{op}/{id}", func(w http.ResponseWriter, r *http.Request) {
		err := c.Action(r.PathValue("op"), r.PathValue("id"), time.Now().Unix(), false)
		if err != nil {
			if errors.Is(err, denied) {
				http.Error(w, denied.Error(), 409)
			} else {
				http.Error(w, "Could not confirm the operation. Check gateway status.", 503)
			}
			return
		}
		w.Header().Set("HX-Refresh", "true")
		fmt.Fprint(w, "OK")
	})
	mux.HandleFunc("GET /", func(w http.ResponseWriter, r *http.Request) {
		v, err := c.page(strings.TrimPrefix(r.URL.Path, "/"), r.URL.Query().Get("id"), time.Now().Unix())
		if errors.Is(err, missing) {
			http.NotFound(w, r)
			return
		}
		var buf bytes.Buffer
		if err == nil {
			err = ui.Execute(&buf, v)
		}
		if err != nil {
			http.Error(w, "Cannot load console", 500)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		buf.WriteTo(w)
	})
	basic := []byte("Basic " + base64.StdEncoding.EncodeToString([]byte("admin:"+c.cfg.Token)))
	bearer := []byte("Bearer " + c.cfg.Token)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Cache-Control", "no-store")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'; style-src 'self' 'unsafe-inline'")
		if r.Method == "POST" && r.URL.Path == "/callbacks/slack" && c.cfg.SlackSecret != "" {
			c.slackCallback(w, r)
			return
		}
		if r.URL.Path != "/healthz" {
			auth := []byte(r.Header.Get("Authorization"))
			if subtle.ConstantTimeCompare(auth, bearer) != 1 {
				if subtle.ConstantTimeCompare(auth, basic) != 1 {
					h.Set("WWW-Authenticate", `Basic realm="Turing Wall"`)
					http.Error(w, "Sign in with admin and ADMIN_TOKEN", 401)
					return
				}
				if r.Method == "POST" && r.Header.Get("HX-Request") != "true" {
					http.Error(w, "Missing request verification", 403)
					return
				}
			}
		}
		mux.ServeHTTP(w, r)
	})
}
