// Package hostmatch provides domain glob and literal-IP CIDR matching for
// host-based access control, shared by the allowlist and secrets transforms.
package hostmatch

import (
	"fmt"
	"net"
	"net/netip"
	"path"
	"strings"
	"unicode/utf8"
)

type suffixPattern struct {
	dotSuffix string // e.g. ".example.com"
	bare      string // e.g. "example.com"
}

// Matcher checks whether a host matches a set of domain globs or, when the
// host is a literal IP address, a set of CIDR ranges.
type Matcher struct {
	wildcardAll bool
	exact       map[string]struct{}
	suffixes    []suffixPattern
	globs       []string
	cidrs       []netip.Prefix
}

// New creates a Matcher from domain globs and CIDR strings.
func New(domains []string, cidrs []string) (*Matcher, error) {
	m := &Matcher{}

	for _, d := range domains {
		pattern := ASCIILower(d)
		if pattern == "*" {
			m.wildcardAll = true
			continue
		}
		if strings.HasPrefix(pattern, "*.") && !hasGlobMeta(pattern[2:]) {
			m.suffixes = append(m.suffixes, suffixPattern{
				dotSuffix: pattern[1:],
				bare:      pattern[2:],
			})
			continue
		}
		if !hasGlobMeta(pattern) {
			if m.exact == nil {
				m.exact = make(map[string]struct{}, len(domains))
			}
			m.exact[pattern] = struct{}{}
			continue
		}
		m.globs = append(m.globs, pattern)
	}

	if len(cidrs) > 0 {
		m.cidrs = make([]netip.Prefix, 0, len(cidrs))
		for _, cidr := range cidrs {
			prefix, err := netip.ParsePrefix(cidr)
			if err != nil {
				return nil, fmt.Errorf("parsing CIDR %q: %w", cidr, err)
			}
			m.cidrs = append(m.cidrs, prefix.Masked())
		}
	}

	return m, nil
}

func hasGlobMeta(s string) bool {
	return strings.ContainsAny(s, "*?[\\")
}

// Matches returns true if the host matches any domain glob, or — when the
// host is itself a literal IP — falls inside any configured CIDR range. The
// host should already have the port stripped. Hosts that are not in canonical
// form (see IsCanonicalHost) never match.
func (m *Matcher) Matches(host string) bool {
	if !IsCanonicalHost(host) {
		return false
	}
	if m.wildcardAll {
		return true
	}

	if len(m.exact) > 0 || len(m.suffixes) > 0 || len(m.globs) > 0 {
		lower := ASCIILower(host)
		if _, ok := m.exact[lower]; ok {
			return true
		}
		for _, s := range m.suffixes {
			if strings.HasSuffix(lower, s.dotSuffix) || lower == s.bare {
				return true
			}
		}
		for _, pattern := range m.globs {
			if matched, _ := path.Match(pattern, lower); matched {
				return true
			}
		}
	}

	if len(m.cidrs) > 0 && len(host) > 0 && ((host[0] >= '0' && host[0] <= '9') || strings.IndexByte(host, ':') >= 0) {
		if addr, err := netip.ParseAddr(host); err == nil {
			addr = addr.Unmap()
			for _, cidr := range m.cidrs {
				if cidr.Contains(addr) {
					return true
				}
			}
		}
	}

	return false
}

// IsCanonicalHost reports whether host (port already stripped) is in the
// ASCII form the network stack dials. Non-ASCII names are rejected because
// policy would compare them differently than the transport's IDNA encoding,
// and "%" is rejected because an IPv6 zone identifier would let an IP literal
// carry an arbitrary domain-like suffix.
func IsCanonicalHost(host string) bool {
	for i := 0; i < len(host); i++ {
		if host[i] >= utf8.RuneSelf || host[i] == '%' {
			return false
		}
	}
	return true
}

// MatchGlob matches a domain against a glob pattern.
// "*" matches any host. "*.example.com" matches any subdomain depth and
// "example.com" itself. Matching is ASCII case-insensitive per RFC 4343;
// Unicode case folding is deliberately not applied (e.g. U+0130 must not
// fold to "i").
func MatchGlob(pattern, name string) bool {
	pattern = ASCIILower(pattern)
	name = ASCIILower(name)
	if pattern == "*" {
		return true
	}
	if strings.HasPrefix(pattern, "*.") {
		suffix := pattern[1:] // ".example.com"
		return strings.HasSuffix(name, suffix) || name == pattern[2:]
	}
	if !hasGlobMeta(pattern) {
		return pattern == name
	}
	matched, _ := path.Match(pattern, name)
	return matched
}

// ASCIILower lowercases ASCII A-Z without applying Unicode case folding.
func ASCIILower(s string) string {
	for i := 0; i < len(s); i++ {
		if 'A' <= s[i] && s[i] <= 'Z' {
			b := []byte(s)
			for j := i; j < len(b); j++ {
				if 'A' <= b[j] && b[j] <= 'Z' {
					b[j] += 'a' - 'A'
				}
			}
			return string(b)
		}
	}
	return s
}

// StripPort removes the port from a host:port string. If there's no port,
// the host is returned. IPv6 brackets (e.g. [::1]) are stripped for clean
// IP parsing and domain matching.
func StripPort(host string) string {
	if h, _, err := net.SplitHostPort(host); err == nil {
		return strings.Trim(h, "[]")
	}
	return strings.Trim(host, "[]")
}
