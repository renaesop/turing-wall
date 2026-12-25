// Command wirebuild builds the CGO-free Caddy gateway with a read-only
// observation point for wire-order header names. No change is made to GOROOT,
// the module cache, the HTTP parser's validation rules or the forwarded headers.
package main

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
)

func main() {
	if err := build(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func build() error {
	if len(os.Args) != 2 {
		return fmt.Errorf("usage: wirebuild OUTPUT")
	}
	tmp, err := os.MkdirTemp("", "tw-build-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmp)
	// Go intentionally excludes the module cache from overlays. Resolve the
	// pinned x/net with go.sum, then work against a private copy for this build.
	src, err := exec.Command("go", "list", "-mod=readonly", "-f", "{{.Module.Dir}}", "golang.org/x/net/http2").Output()
	if err != nil {
		return fmt.Errorf("locate x/net/http2: %w", err)
	}
	netDir := filepath.Join(tmp, "net")
	if err = os.CopyFS(netDir, os.DirFS(strings.TrimSpace(string(src)))); err != nil {
		return err
	}
	for _, f := range []string{"go.mod", "go.sum"} {
		b, err := os.ReadFile(f)
		if err != nil {
			return err
		}
		if err = os.WriteFile(filepath.Join(tmp, f), b, 0600); err != nil {
			return err
		}
	}
	mod := "-modfile=" + filepath.Join(tmp, "go.mod")
	edit := exec.Command("go", "mod", "edit", mod, "-replace=golang.org/x/net="+netDir)
	edit.Stderr = os.Stderr
	if err = edit.Run(); err != nil {
		return err
	}
	overlays := map[string]string{}
	root := filepath.Join(runtime.GOROOT(), "src", "net")
	// Keep the original readMIMEHeader signature for multipart and other callers.
	changes := []struct{ file, anchor, body string }{
		{filepath.Join(root, "textproto", "reader.go"),
			"func readMIMEHeader(r *Reader, maxMemory, maxHeaders int64) (MIMEHeader, error) {",
			`func readMIMEHeader(r *Reader, maxMemory, maxHeaders int64) (MIMEHeader, error) {
 return readWithOrder(r,maxMemory,maxHeaders,nil)
}
func (r *Reader) ReadMIMEHeaderWithOrder(observe func(string)) (MIMEHeader,error) {
 return readWithOrder(r,math.MaxInt64,math.MaxInt64,observe)
}
func readWithOrder(r *Reader, maxMemory, maxHeaders int64, observe func(string)) (MIMEHeader,error) {`},
		{filepath.Join(root, "textproto", "reader.go"), "key, ok := canonicalMIMEHeaderKey(k)",
			"if observe!=nil { observe(string(k)) }\nkey, ok := canonicalMIMEHeaderKey(k)"},
		{filepath.Join(root, "http", "request.go"), "type Request struct {", "type Request struct {\ntwOrder []string"},
		{filepath.Join(root, "http", "request.go"), "mimeHeader, err := tp.ReadMIMEHeader()",
			"mimeHeader, err := tp.ReadMIMEHeaderWithOrder(req.TuringWallObserveField)"},
	}
	for _, file := range []string{filepath.Join(netDir, "http2", "server.go"), filepath.Join(root, "http", "h2_bundle.go")} {
		changes = append(changes, struct{ file, anchor, body string }{file, "bodyOpen := !f.StreamEnded()", `for _,field:=range f.RegularFields(){req.TuringWallObserveField(field.Name)}
bodyOpen := !f.StreamEnded()`})
	}
	sources := map[string]string{}
	for _, c := range changes {
		s, ok := sources[c.file]
		if !ok {
			b, err := os.ReadFile(c.file)
			if err != nil {
				return err
			}
			s = string(b)
		}
		if strings.Count(s, c.anchor) != 1 {
			return fmt.Errorf("unsupported HTTP parser in %s: review header capture before upgrading", c.file)
		}
		sources[c.file] = strings.Replace(s, c.anchor, c.body, 1)
	}
	// Mark oversize input as unavailable instead of fingerprinting a prefix.
	sources[filepath.Join(root, "http", "request.go")] += `
func (r *Request) TuringWallObserveField(name string) {
 if len(r.twOrder)>128 {return}
 r.twOrder=append(r.twOrder,name)
}
func (r *Request) TuringWallHeaderOrder() []string {
 if len(r.twOrder)>128 {return nil}
 return r.twOrder
}
`
	for file, s := range sources {
		dst := filepath.Join(tmp, filepath.Base(file))
		if err = os.WriteFile(dst, []byte(s), 0600); err != nil {
			return err
		}
		overlays[file] = dst
	}
	data, err := json.Marshal(map[string]any{"Replace": overlays})
	if err != nil {
		return err
	}
	overlay := filepath.Join(tmp, "overlay.json")
	if err = os.WriteFile(overlay, data, 0600); err != nil {
		return err
	}
	cmd := exec.Command("go", "build", "-mod=readonly", mod, "-trimpath", "-overlay="+overlay, "-o", os.Args[1], "./gateway/cmd/caddy")
	cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
	return cmd.Run()
}
