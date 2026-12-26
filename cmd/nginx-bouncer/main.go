// nginx-bouncer runs the local auth_request and policy endpoints on
// separate Unix sockets. Neither endpoint listens on a TCP port.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"github.com/renaesop/turing-wall/internal/bouncer"
)

func listen(path string, mode os.FileMode) (net.Listener, error) {
	if !filepath.IsAbs(path) {
		return nil, errors.New("socket path must be absolute")
	}
	dir, err := os.Stat(filepath.Dir(path))
	if err != nil {
		return nil, err
	}
	if !dir.IsDir() || dir.Mode().Perm()&0022 != 0 {
		return nil, errors.New("socket directory must not be group or world writable")
	}
	ln, err := net.Listen("unix", path)
	if err != nil {
		return nil, err
	}
	if err = os.Chmod(path, mode); err != nil {
		ln.Close()
		return nil, err
	}
	return ln, nil
}

func run(ctx context.Context, dir string) error {
	var s bouncer.Server
	admin, err := listen(filepath.Join(dir, "admin.sock"), 0600)
	if err != nil {
		return err
	}
	defer admin.Close()
	check, err := listen(filepath.Join(dir, "check.sock"), 0660)
	if err != nil {
		return err
	}
	defer check.Close()

	done := make(chan error, 2)
	for ln, handler := range map[net.Listener]http.HandlerFunc{admin: s.Admin, check: s.Check} {
		srv := &http.Server{Handler: handler, ReadTimeout: 3 * time.Second, WriteTimeout: 3 * time.Second, IdleTimeout: 10 * time.Second, MaxHeaderBytes: 16384}
		defer srv.Close()
		go func() { done <- srv.Serve(ln) }()
	}
	select {
	case err := <-done:
		return fmt.Errorf("socket server: %w", err)
	case <-ctx.Done():
		return nil
	}
}

func main() {
	dir := flag.String("socket-dir", "/run/turing-wall", "existing private directory shared with NGINX workers")
	flag.Parse()
	// No momentary access for other users between bind and chmod.
	syscall.Umask(0077)
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	if err := run(ctx, *dir); err != nil {
		log.Fatal(err)
	}
}
