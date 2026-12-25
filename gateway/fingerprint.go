package gateway

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"fmt"
	"net"
	"sort"
	"strings"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
)

// The handshake and all subsequent requests share the connection's context.
type helloKey struct{}
type helloMatcher struct{}

func (helloMatcher) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{ID: "tls.handshake_match.turing_ja4", New: func() caddy.Module { return new(helloMatcher) }}
}
func (helloMatcher) Match(hello *tls.ClientHelloInfo) bool {
	if dst, ok := hello.Context().Value(helloKey{}).(*string); ok {
		*dst = ja4(hello)
	}
	return true
}
func attachHello(s *caddyhttp.Server) {
	s.RegisterConnContext(func(ctx context.Context, _ net.Conn) context.Context {
		return context.WithValue(ctx, helloKey{}, new(string))
	})
	for _, p := range s.TLSConnPolicies {
		if p.MatchersRaw == nil {
			p.MatchersRaw = caddy.ModuleMap{}
		}
		p.MatchersRaw["turing_ja4"] = []byte("{}")
	}
}

func grease(v uint16) bool { return v&0x0f0f == 0x0a0a && byte(v>>8) == byte(v) }
func digest(s string) string {
	if s == "" {
		return "000000000000"
	}
	hash := sha256.Sum256([]byte(s))
	return fmt.Sprintf("%x", hash[:6])
}
func ja4(h *tls.ClientHelloInfo) string {
	var version uint16
	for _, v := range h.SupportedVersions {
		if !grease(v) && v > version {
			version = v
		}
	}
	ver := map[uint16]string{0x0304: "13", 0x0303: "12", 0x0302: "11", 0x0301: "10"}[version]
	if ver == "" {
		ver = "00"
	}
	sni := "i"
	if h.ServerName != "" {
		sni = "d"
	}
	var ciphers, extensions, signatures []string
	for _, n := range h.CipherSuites {
		if !grease(n) {
			ciphers = append(ciphers, fmt.Sprintf("%04x", n))
		}
	}
	count := 0
	for _, n := range h.Extensions {
		if !grease(n) {
			count++
			if n != 0 && n != 16 {
				extensions = append(extensions, fmt.Sprintf("%04x", n))
			}
		}
	}
	for _, n := range h.SignatureSchemes {
		if !grease(uint16(n)) {
			signatures = append(signatures, fmt.Sprintf("%04x", uint16(n)))
		}
	}
	sort.Strings(ciphers)
	sort.Strings(extensions)
	ext := strings.Join(extensions, ",")
	if len(signatures) > 0 {
		ext += "_" + strings.Join(signatures, ",")
	}
	alpn := "00"
	if len(h.SupportedProtos) > 0 && len(h.SupportedProtos[0]) > 0 {
		proto := h.SupportedProtos[0]
		alpn = string([]byte{proto[0], proto[len(proto)-1]})
		for _, v := range alpn {
			if !(v >= '0' && v <= '9' || v >= 'A' && v <= 'Z' || v >= 'a' && v <= 'z') {
				raw := fmt.Sprintf("%x", proto)
				alpn = raw[:1] + raw[len(raw)-1:]
				break
			}
		}
	}
	return fmt.Sprintf("t%s%s%02d%02d%s_%s_%s", ver, sni, min(len(ciphers), 99), min(count, 99), alpn,
		digest(strings.Join(ciphers, ",")), digest(ext))
}

// ja4hAB retains only JA4H's request and ordered-name components. No
// cookie names or values are fingerprinted. Missing order stays unknown.
func ja4hAB(method, language string, major, minor int, order []string) string {
	if len(order) == 0 || len(method) < 2 || major < 1 || major > 2 || minor < 0 || minor > 1 {
		return ""
	}
	method = strings.ToLower(method[:2])
	for _, ch := range method {
		if ch < 'a' || ch > 'z' {
			return ""
		}
	}
	cookie, referer := "n", "n"
	names := make([]string, 0, len(order))
	for _, name := range order {
		switch {
		case strings.EqualFold(name, "Cookie"):
			cookie = "c"
		case strings.EqualFold(name, "Referer"):
			referer = "r"
		case strings.HasPrefix(name, ":"):
		default:
			names = append(names, name)
		}
	}
	lang := []byte("0000")
	i := 0
	for j := 0; j < len(language) && i < 4; j++ {
		b := language[j]
		if b == '-' {
			continue
		}
		if b >= 'A' && b <= 'Z' {
			b += 'a' - 'A'
		}
		if b < 'a' || b > 'z' {
			break
		}
		lang[i] = b
		i++
	}
	return fmt.Sprintf("%s%d%d%s%s%02d%s_%s", method, major, minor, cookie, referer, min(len(names), 99), lang, digest(strings.Join(names, ",")))
}
