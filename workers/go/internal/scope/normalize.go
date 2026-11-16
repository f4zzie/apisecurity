// Package scope is the Go implementation of APIsec's scope policy. It must agree with
// apisec.domain.scope / apisec.domain.urls; workers/contracts/*-vectors.json enforce that.
package scope

import (
	"errors"
	"fmt"
	"net/netip"
	"strconv"
	"strings"

	"golang.org/x/net/idna"
)

const maxURLLength = 8192

var defaultPort = map[string]int{"http": 80, "https": 443, "ws": 80, "wss": 443}

type URL struct {
	Scheme      string
	Host        string // lower-case, A-label, IPv6 without brackets
	Port        int
	Path        string
	Query       string
	HasUserinfo bool
}

func (u URL) Netloc() string {
	h := u.Host
	if strings.Contains(h, ":") {
		h = "[" + h + "]"
	}
	if defaultPort[u.Scheme] == u.Port {
		return h
	}
	return h + ":" + strconv.Itoa(u.Port)
}
func (u URL) Origin() string    { return u.Scheme + "://" + u.Netloc() }
func (u URL) Canonical() string { return u.Origin() + u.Path }
func (u URL) CanonicalWithQuery() string {
	if u.Query != "" {
		return u.Canonical() + "?" + u.Query
	}
	return u.Canonical()
}

func isCtl(b byte) bool { return b <= 0x20 || b == 0x7f }

func trimSpace(s string) string {
	return strings.TrimFunc(s, func(r rune) bool {
		return r == ' ' || (r >= 0x09 && r <= 0x0d) || (r >= 0x1c && r <= 0x1f) || r == 0x85 || r == 0xa0 ||
			r == 0x1680 || (r >= 0x2000 && r <= 0x200a) || r == 0x2028 || r == 0x2029 || r == 0x202f || r == 0x205f || r == 0x3000
	})
}

func NormalizeHost(host string) (string, error) {
	host = strings.ToLower(strings.TrimRight(trimSpace(host), "."))
	if host == "" {
		return "", errors.New("empty host")
	}
	if strings.HasPrefix(host, "[") && strings.HasSuffix(host, "]") {
		host = host[1 : len(host)-1]
	}
	if addr, err := netip.ParseAddr(host); err == nil && addr.Zone() == "" {
		return addr.Unmap().String(), nil
	}
	ascii := true
	for i := 0; i < len(host); i++ {
		c := host[i]
		if c == '%' || isCtl(c) || c == '/' || c == '\\' || c == '@' || c == '#' || c == '?' {
			return "", errors.New("illegal character in host")
		}
		if c >= 0x80 {
			ascii = false
		}
	}
	if ascii {
		return host, nil
	}
	a, err := idna.Lookup.ToASCII(host)
	if err != nil {
		return "", fmt.Errorf("invalid internationalised host: %w", err)
	}
	return strings.ToLower(a), nil
}

func isHex(c byte) bool {
	return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')
}
func unhex(c byte) byte {
	switch {
	case c >= '0' && c <= '9':
		return c - '0'
	case c >= 'a' && c <= 'f':
		return c - 'a' + 10
	default:
		return c - 'A' + 10
	}
}
func isUnreserved(c byte) bool {
	return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '.' || c == '_' || c == '~'
}

const segSafe = "%!$&'()*+,;=:@-._~"
const upperhex = "0123456789ABCDEF"

func normalizeSegment(seg string) string {
	var b strings.Builder
	for i := 0; i < len(seg); i++ {
		c := seg[i]
		if c == '%' && i+2 < len(seg) && isHex(seg[i+1]) && isHex(seg[i+2]) {
			v := unhex(seg[i+1])<<4 | unhex(seg[i+2])
			if isUnreserved(v) {
				b.WriteByte(v)
			} else {
				b.WriteByte('%')
				b.WriteByte(upperhex[v>>4])
				b.WriteByte(upperhex[v&15])
			}
			i += 2
			continue
		}
		if isUnreserved(c) || strings.IndexByte(segSafe, c) >= 0 {
			b.WriteByte(c)
		} else {
			b.WriteByte('%')
			b.WriteByte(upperhex[c>>4])
			b.WriteByte(upperhex[c&15])
		}
	}
	return b.String()
}

// NormalizePath removes dot segments and normalises percent-encoding. Empty segments and
// trailing slashes are preserved; encoded slashes stay encoded.
func NormalizePath(path string) string {
	if path == "" {
		return "/"
	}
	if !strings.HasPrefix(path, "/") {
		path = "/" + path
	}
	segs := strings.Split(path, "/")[1:]
	out := make([]string, 0, len(segs))
	for i, seg := range segs {
		norm := normalizeSegment(seg)
		last := i == len(segs)-1
		switch norm {
		case ".":
			if last {
				out = append(out, "")
			}
			continue
		case "..":
			if len(out) > 0 {
				out = out[:len(out)-1]
			}
			if last {
				out = append(out, "")
			}
			continue
		}
		out = append(out, norm)
	}
	return "/" + strings.Join(out, "/")
}

func pctDecode(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '%' && i+2 < len(s) && isHex(s[i+1]) && isHex(s[i+2]) {
			b.WriteByte(unhex(s[i+1])<<4 | unhex(s[i+2]))
			i += 2
			continue
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

func NormalizeURL(raw string) (URL, error) {
	var u URL
	s := trimSpace(raw)
	if len(s) > maxURLLength {
		return u, errors.New("URL too long")
	}
	for i := 0; i < len(s); i++ {
		if isCtl(s[i]) {
			return u, errors.New("control or whitespace character in URL")
		}
	}
	beforeQuery := s
	if i := strings.IndexByte(s, '?'); i >= 0 {
		beforeQuery = s[:i]
	}
	if strings.Contains(beforeQuery, "\\") {
		return u, errors.New("backslash in URL")
	}
	colon := strings.IndexByte(s, ':')
	if colon <= 0 {
		return u, errors.New("unsupported scheme")
	}
	scheme := strings.ToLower(s[:colon])
	if _, ok := defaultPort[scheme]; !ok {
		return u, fmt.Errorf("unsupported scheme %q", scheme)
	}
	rest := s[colon+1:]
	if !strings.HasPrefix(rest, "//") {
		return u, errors.New("missing host")
	}
	rest = rest[2:]
	if i := strings.IndexByte(rest, '#'); i >= 0 {
		rest = rest[:i]
	}
	query := ""
	if i := strings.IndexByte(rest, '?'); i >= 0 {
		query, rest = rest[i+1:], rest[:i]
	}
	netloc, path := rest, ""
	if i := strings.IndexByte(rest, '/'); i >= 0 {
		netloc, path = rest[:i], rest[i:]
	}
	if netloc == "" {
		return u, errors.New("missing host")
	}
	hostport := netloc
	if i := strings.LastIndexByte(netloc, '@'); i >= 0 {
		u.HasUserinfo = true
		hostport = netloc[i+1:]
	}
	host, portStr := hostport, ""
	if strings.HasPrefix(hostport, "[") {
		end := strings.IndexByte(hostport, ']')
		if end < 0 {
			return u, errors.New("invalid IPv6 literal")
		}
		host = hostport[1:end]
		tail := hostport[end+1:]
		if tail != "" {
			if !strings.HasPrefix(tail, ":") {
				return u, errors.New("invalid port")
			}
			portStr = tail[1:]
		}
		if _, err := netip.ParseAddr(host); err != nil {
			return u, errors.New("invalid IPv6 literal")
		}
	} else if i := strings.LastIndexByte(hostport, ':'); i >= 0 {
		host, portStr = hostport[:i], hostport[i+1:]
		if strings.Contains(host, ":") {
			return u, errors.New("invalid host")
		}
	}
	port := defaultPort[scheme]
	if portStr != "" {
		for i := 0; i < len(portStr); i++ {
			if portStr[i] < '0' || portStr[i] > '9' {
				return u, errors.New("invalid port")
			}
		}
		p, err := strconv.Atoi(portStr)
		if err != nil || p <= 0 || p >= 65536 {
			return u, errors.New("invalid port")
		}
		port = p
	}
	if host == "" {
		return u, errors.New("missing host")
	}
	if strings.Contains(host, "%") {
		host = pctDecode(host)
	}
	h, err := NormalizeHost(host)
	if err != nil {
		return u, err
	}
	u.Scheme, u.Host, u.Port, u.Path, u.Query = scheme, h, port, NormalizePath(path), query
	return u, nil
}
