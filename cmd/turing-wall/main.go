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
		Token: os.Getenv("ADMIN_TOKEN"), LogDir: env("LOG_DIR", "data/logs"), StateDB: env("STATE_DB", "data/control.sqlite"),
		Admin: env("CADDY_ADMIN", "http://127.0.0.1:2019"), Console: env("CONSOLE_URL", "http://127.0.0.1:8180"),
		ModelURL: os.Getenv("LLM_BASE_URL"), Model: env("LLM_MODEL", "qwen3.5:35b"), ModelKey: os.Getenv("LLM_API_KEY"),
		Webhook: os.Getenv("WEBHOOK_URL"), WebhookKind: env("WEBHOOK_KIND", "slack"),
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
		case "offline":
			fs := flag.NewFlagSet("offline", flag.ContinueOnError)
			normal := fs.String("normal", "", "directory with pinned normal traffic datasets")
			zeek := fs.String("zeek", "", "Zeek HTTP JSON log")
			expr := fs.String("expression", "", "optional CEL expression to project onto known fields")
			if err := fs.Parse(os.Args[2:]); err != nil {
				return err
			}
			if (*normal == "") == (*zeek == "") || *zeek != "" && *expr != "" || fs.NArg() != 0 {
				return errors.New("choose --normal DIR [--expression CEL] or --zeek FILE")
			}
			var result map[string]any
			var err error
			if *normal != "" {
				result, err = logs.Benchmark(*normal, *expr)
			} else {
				result, err = logs.Zeek(*zeek)
			}
			if err != nil {
				return err
			}
			output := json.NewEncoder(os.Stdout)
			output.SetIndent("", "  ")
			return output.Encode(result)
		default:
			return fmt.Errorf("usage: turing-wall [health|offline]")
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
