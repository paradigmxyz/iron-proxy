// Package dnsguard rejects upstream connections to denied IP ranges at dial
// time. Enforcement runs in net.Dialer.Control after DNS resolution, so a
// hostname that resolves to a denied IP — even via DNS rebinding — is caught
// before the TCP connect.
package dnsguard

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"syscall"
)

var metadataAddresses = []netip.Addr{
	netip.MustParseAddr("169.254.169.254"),
	netip.MustParseAddr("fd00:ec2::254"),
	netip.MustParseAddr("fd20:ce::254"),
}

// DefaultDenyCIDRs is the secure-default list applied when the operator has
// not configured upstream_deny_cidrs. It blocks cloud instance metadata
// endpoints and loopback. RFC1918 is intentionally excluded — many legitimate
// iron-proxy deployments target private corporate networks.
var DefaultDenyCIDRs = defaultDenyCIDRs()

func defaultDenyCIDRs() []string {
	cidrs := make([]string, 0, len(metadataAddresses)+8)
	for _, address := range metadataAddresses {
		cidrs = append(cidrs, netip.PrefixFrom(address, address.BitLen()).String())
	}
	return append(cidrs,
		"127.0.0.0/8",
		"::1/128",
		"0.0.0.0/8",
		"::/128",
		"169.254.0.0/16",
		"fe80::/10",
		"64:ff9b::/96",
		"2002::/16",
	)
}

// ContainsMetadataAddress reports whether prefix contains a known cloud
// instance metadata address.
func ContainsMetadataAddress(prefix netip.Prefix) bool {
	for _, address := range metadataAddresses {
		if prefix.Contains(address) {
			return true
		}
	}
	return false
}

// DenyError reports a connection refused because the resolved address falls
// inside a denied CIDR.
type DenyError struct {
	Address string
	Prefix  netip.Prefix
}

func (e *DenyError) Error() string {
	return fmt.Sprintf("denied by upstream_deny_cidrs: %s in %s", e.Address, e.Prefix)
}

// IsDenyError reports whether err (or any wrapped error) is a *DenyError.
func IsDenyError(err error) bool {
	var de *DenyError
	return errors.As(err, &de)
}

// Guard holds the compiled deny prefixes and exposes hooks for the dialer.
// The zero value is a valid empty guard whose DialControl is a no-op.
type Guard struct {
	prefixes []netip.Prefix
}

// New compiles a Guard from CIDR strings. CIDR notation is required: bare IPs
// like "1.2.3.4" are rejected, forcing operators to be explicit about scope.
// A nil or empty list yields an empty guard whose checks always pass.
func New(cidrs []string) (*Guard, error) {
	prefixes := make([]netip.Prefix, 0, len(cidrs))
	for _, raw := range cidrs {
		p, err := parsePrefix(raw)
		if err != nil {
			return nil, err
		}
		prefixes = append(prefixes, p)
	}
	return &Guard{prefixes: prefixes}, nil
}

// ValidateCIDRs reports whether every entry in cidrs is a valid CIDR string
// in the form Guard expects (CIDR notation required; bare IPs rejected).
// Use this when only validation is needed — e.g. config validation that runs
// before a Guard is built.
func ValidateCIDRs(cidrs []string) error {
	for _, raw := range cidrs {
		if _, err := parsePrefix(raw); err != nil {
			return err
		}
	}
	return nil
}

func parsePrefix(raw string) (netip.Prefix, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return netip.Prefix{}, fmt.Errorf("empty CIDR entry")
	}
	if !strings.Contains(s, "/") {
		return netip.Prefix{}, fmt.Errorf("invalid CIDR %q: must be CIDR notation, e.g. 1.2.3.4/32 or ::1/128", raw)
	}
	p, err := netip.ParsePrefix(s)
	if err != nil {
		return netip.Prefix{}, fmt.Errorf("invalid CIDR %q: %w", raw, err)
	}
	return p.Masked(), nil
}

// IsDenied reports whether ip falls inside any configured deny prefix. Any
// IPv6 zone is ignored: a zoned address names the same host as the unzoned
// one for deny purposes.
func (g *Guard) IsDenied(ip netip.Addr) bool {
	if g == nil || len(g.prefixes) == 0 {
		return false
	}
	_, denied := g.match(ip)
	return denied
}

func (g *Guard) match(ip netip.Addr) (netip.Prefix, bool) {
	ip = ip.WithZone("").Unmap()
	for _, p := range g.prefixes {
		if p.Contains(ip) {
			return p, true
		}
	}
	return netip.Prefix{}, false
}

// Enabled reports whether the guard has any configured deny prefixes.
func (g *Guard) Enabled() bool {
	return g != nil && len(g.prefixes) > 0
}

// CheckAddr returns a *DenyError if addr is unspecified or falls inside any
// configured deny prefix. Any IPv6 zone is ignored and 4-in-6 mapped addresses
// are unmapped before matching.
func (g *Guard) CheckAddr(addr netip.Addr) error {
	return g.checkAddr(addr, addr.String())
}

func (g *Guard) checkAddr(addr netip.Addr, rawHost string) error {
	unmapped := addr.WithZone("").Unmap()
	if unmapped.IsUnspecified() {
		return &DenyError{
			Address: rawHost,
			Prefix:  netip.PrefixFrom(unmapped, unmapped.BitLen()),
		}
	}
	if g == nil || len(g.prefixes) == 0 {
		return nil
	}
	if p, denied := g.match(unmapped); denied {
		return &DenyError{Address: rawHost, Prefix: p}
	}
	return nil
}

// DialControl is the net.Dialer.Control hook. Go invokes it after DNS
// resolution with the literal "host:port" about to be connected to; host is
// already an IP at this point, so name-based dials and IP-literal dials
// (e.g. SOCKS5 IPv4 atyp) are both covered. Returning an error aborts the
// connect. Unspecified addresses (0.0.0.0, ::) are always refused. An address
// that cannot be parsed is refused when the guard has prefixes configured.
func (g *Guard) DialControl(_ string, address string, _ syscall.RawConn) error {
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		host = address
	}
	// Go renders a zoned IPv4-mapped address as "a.b.c.d%zone", which
	// netip.ParseAddr rejects, so strip the zone before parsing.
	ipStr, _, _ := strings.Cut(host, "%")
	addr, err := netip.ParseAddr(ipStr)
	if err != nil {
		if g == nil || len(g.prefixes) == 0 {
			return nil
		}
		return fmt.Errorf("upstream_deny_cidrs: refusing unparseable dial address %q", address)
	}
	return g.checkAddr(addr, host)
}
