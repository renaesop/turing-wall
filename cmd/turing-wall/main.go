package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/joho/godotenv"
	"github.com/renaesop/turing-wall/internal/control"
	"github.com/renaesop/turing-wall/internal/logs"
)

func env(key, def string) string {
	if v, ok := os.LookupEnv(key); ok {
		return v
	}
	return def
}

func config() (control.Config, error) {
	if err := godotenv.Load(); err != nil && !os.IsNotExist(err) {
		return control.Config{}, errors.New("cannot load .env")
	}
	c := control.Config{
		Gateway: env("TW_GATEWAY", "caddy"), SocketDir: env("NGINX_SOCKET_DIR", "/run/turing-wall"),
		Token: os.Getenv("ADMIN_TOKEN"), LogDir: env("LOG_DIR", "data/logs"), StateDB: env("STATE_DB", "data/control.sqlite"),
		Admin: env("CADDY_ADMIN", "http://127.0.0.1:2019"), Console: env("CONSOLE_URL", "http://127.0.0.1:8180"),
		ModelURL: os.Getenv("LLM_BASE_URL"), Model: os.Getenv("LLM_MODEL"), ModelKey: os.Getenv("LLM_API_KEY"),
		Webhook: os.Getenv("WEBHOOK_URL"), WebhookKind: env("WEBHOOK_KIND", "slack"),
		SlackTeam: os.Getenv("SLACK_TEAM_ID"), SlackSecret: os.Getenv("SLACK_SIGNING_SECRET"),
		PagerDutyKey: os.Getenv("PAGERDUTY_ROUTING_KEY"),
	}
	if c.Gateway == control.NginxLog || c.Gateway == control.NginxAuth {
		c.StateDB = env("STATE_DB", "data/nginx.sqlite")
		c.LogDir = env("LOG_DIR", "data/nginx-logs")
	}
	if c.ModelURL != "" && strings.TrimSpace(c.Model) == "" {
		return c, errors.New("set LLM_MODEL explicitly when enabling model review")
	}
	for v := range strings.SplitSeq(os.Getenv("SLACK_APPROVERS"), ",") {
		if v = strings.TrimSpace(v); v != "" {
			c.SlackApprovers = append(c.SlackApprovers, v)
		}
	}
	for v := range strings.SplitSeq(os.Getenv("SCRIPT_JA4"), ",") {
		if v = strings.TrimSpace(v); v != "" {
			c.Scripts = append(c.Scripts, v)
		}
	}
	var err error
	if c.Days, err = strconv.Atoi(env("SHADOW_DAYS", "7")); err != nil {
		return c, err
	}
	if c.Top, err = strconv.Atoi(env("TOP_N", "5")); err != nil {
		return c, err
	}
	if c.Min, err = strconv.Atoi(env("MIN_REQUESTS", "20")); err != nil {
		return c, err
	}
	if c.WindowSeconds, err = strconv.ParseInt(env("ANALYSIS_WINDOW_SECONDS", strconv.Itoa(logs.Window)), 10, 64); err != nil || c.WindowSeconds <= 0 {
		return c, errors.New("invalid ANALYSIS_WINDOW_SECONDS")
	}
	if _, err = logs.WindowWidth(c.WindowSeconds); err != nil {
		return c, err
	}
	c.HeaderModelReview, err = strconv.ParseBool(env("HEADER_MODEL_REVIEW", "false"))
	if err != nil {
		return c, errors.New("invalid HEADER_MODEL_REVIEW")
	}
	c.Sampling, err = strconv.ParseBool(env("SAMPLING_ENABLED", "false"))
	return c, err
}

func run() error {
	if len(os.Args) > 1 {
		switch os.Args[1] {
		case "health":
			client := http.Client{Timeout: 3 * time.Second, Transport: &http.Transport{}}
			r, err := client.Get("http://127.0.0.1:8180/healthz")
			if err != nil {
				return err
			}
			defer r.Body.Close()
			if r.StatusCode != 200 {
				return errors.New("unhealthy control plane")
			}
			return nil
		case "timeline", "evaluate":
			timeline := os.Args[1] == "timeline"
			fs := flag.NewFlagSet(os.Args[1], flag.ContinueOnError)
			var dir, trace, normal, site, holdout string
			var summary bool
			var end, start int64
			if timeline {
				fs.StringVar(&holdout, "holdout", "", "timestamped labeled metadata JSONL")
				fs.Int64Var(&start, "start", 0, "first held-out window boundary in Unix seconds")
				fs.BoolVar(&summary, "summary", false, "report aggregate first-pass coverage instead of individual windows")
				fs.StringVar(&trace, "trace", "", "staged HTTP recorder metadata JSONL")
				fs.StringVar(&normal, "normal", "", "directory with pinned normal splits")
				fs.StringVar(&site, "site", "", "trace host alias for background traffic")
			} else {
				fs.StringVar(&dir, "logs", "", "isolated metadata directory")
				fs.Int64Var(&end, "end", 0, "exclusive end of the analysis window, in Unix seconds")
			}
			width := fs.Int64("window-seconds", logs.Window, "analysis window in seconds (60, 120, 300 or 600)")
			model := fs.Bool("with-model", false, "send masked candidates to the explicitly selected reviewer")
			top := fs.Int("top", 5, "maximum number of candidates")
			if err := fs.Parse(os.Args[2:]); err != nil {
				return err
			}
			if timeline {
				simulated := trace != "" && normal != "" && site != "" && holdout == "" && start == 0
				recorded := holdout != "" && start > 0 && trace == "" && normal == "" && site == ""
				if fs.NArg() != 0 || !simulated && !recorded {
					return errors.New("use timeline --trace FILE --normal DIR --site ALIAS or --holdout FILE --start UNIX")
				}
			}
			if !timeline && (fs.NArg() != 0 || dir == "" || end <= 0) {
				return errors.New("use evaluate --logs DIR --end UNIX [--with-model]")
			}
			if *width <= 0 {
				return errors.New("invalid analysis window")
			}
			if _, err := logs.WindowWidth(*width); err != nil {
				return err
			}
			cfg := control.Config{WindowSeconds: *width, LogDir: dir, Days: 7, Top: *top, Min: 20}
			if *model {
				cfg.ModelURL = os.Getenv("LLM_BASE_URL")
				cfg.Model = os.Getenv("LLM_MODEL")
				cfg.ModelKey = os.Getenv("LLM_API_KEY")
				if cfg.ModelURL == "" || cfg.Model == "" {
					return errors.New("--with-model requires LLM_BASE_URL and LLM_MODEL in the process environment")
				}
			}
			if timeline {
				enc := json.NewEncoder(os.Stdout)
				report := control.TimelineReport{Recorded: holdout != ""}
				emit := func(w control.WindowResult) error {
					if !summary {
						return enc.Encode(w)
					}
					report.Add(w)
					return nil
				}
				var err error
				if report.Recorded {
					err = control.Holdout(cfg, holdout, start, emit)
				} else {
					err = control.Timeline(cfg, trace, normal, site, emit)
				}
				if err != nil || !summary {
					return err
				}
				return enc.Encode(report)
			}
			observations, err := control.Evaluate(cfg, end)
			if err != nil {
				return err
			}
			return json.NewEncoder(os.Stdout).Encode(observations)
		case "offline":
			fs := flag.NewFlagSet("offline", flag.ContinueOnError)
			normal := fs.String("normal", "", "directory with pinned normal traffic datasets")
			zeek := fs.String("zeek", "", "Zeek HTTP JSON log")
			expr := fs.String("expression", "", "restricted CEL expression")
			labeled := fs.String("labeled", "", "normalized labeled JSON file")
			width := fs.Int64("window-seconds", logs.Window, "Zeek window in seconds (60, 120, 300 or 600)")
			limit := fs.Int64("limit-bytes", 0, "read complete Zeek lines in this byte prefix")
			if err := fs.Parse(os.Args[2:]); err != nil {
				return err
			}
			var inputs int
			for _, input := range []string{*normal, *zeek, *labeled} {
				if input != "" {
					inputs++
				}
			}
			if *width <= 0 || *width != logs.Window && *zeek == "" || inputs != 1 || *zeek != "" && *expr != "" || *zeek == "" && *limit != 0 || *labeled != "" && *expr == "" || fs.NArg() != 0 {
				return errors.New("choose --normal DIR [--expression CEL], --zeek FILE [--limit-bytes N], or --labeled FILE --expression CEL")
			}
			var result map[string]any
			var err error
			if *normal != "" {
				result, err = logs.Benchmark(*normal, *expr)
			} else if *labeled != "" {
				result, err = logs.Labeled(*labeled, *expr)
			} else {
				result, err = logs.ZeekWindow(*zeek, *limit, *width)
			}
			if err != nil {
				return err
			}
			output := json.NewEncoder(os.Stdout)
			output.SetIndent("", "  ")
			return output.Encode(result)
		default:
			return fmt.Errorf("usage: turing-wall [health|offline|evaluate|timeline]")
		}
	}
	cfg, err := config()
	if err != nil {
		return err
	}
	state, err := control.New(cfg)
	if err != nil {
		return err
	}
	defer state.Close()
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	server := http.Server{Addr: env("CONTROL_LISTEN", "127.0.0.1:8180"), Handler: state.Handler(), ReadHeaderTimeout: 5 * time.Second, WriteTimeout: 20 * time.Second, IdleTimeout: 60 * time.Second}
	done := make(chan error, 1)
	go func() { done <- server.ListenAndServe() }()
	stopped := make(chan struct{})
	go func() { defer close(stopped); state.Run(ctx) }()
	select {
	case err = <-done:
		cancel()
	case <-ctx.Done():
		timeout, stop := context.WithTimeout(context.Background(), 8*time.Second)
		defer stop()
		err = server.Shutdown(timeout)
	}
	<-stopped
	return err
}

func main() {
	if err := run(); err != nil {
		log.Fatal(err)
	}
}
