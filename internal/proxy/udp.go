package proxy

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/ironsh/iron-proxy/internal/config"
	"github.com/ironsh/iron-proxy/internal/transform"
)

// Audit methods for the UDP relay. An association record covers one UDP
// ASSOCIATE. A datagram record covers the first datagram to a destination.
const (
	udpMethodAssociate = "UDP_ASSOCIATE"
	udpMethodDatagram  = "UDP"
)

// maxUDPDestinations caps the distinct destinations one association may
// address, which bounds its decision cache and its audit volume.
const maxUDPDestinations = 256

// udpHeaderMax is the longest RFC 1928 UDP request header: RSV, FRAG, ATYP,
// a 255-byte domain with its length byte, and PORT.
const udpHeaderMax = 4 + 1 + 255 + 2

type udpDrop int

const (
	dropMalformed udpDrop = iota
	dropFragment
	dropOversize
	dropForeignSource
	dropDenied
	dropUnsolicited
	numUDPDrops
)

var udpDropNames = [numUDPDrops]string{
	dropMalformed:     "malformed",
	dropFragment:      "fragment",
	dropOversize:      "oversize",
	dropForeignSource: "foreign_source",
	dropDenied:        "denied",
	dropUnsolicited:   "unsolicited",
}

// Reasons a destination is denied outside the transform pipeline. A
// pipeline denial is audited by the pipeline run itself.
const (
	udpDenyPort          = "port_not_allowed"
	udpDenyAddress       = "denied_address"
	udpDenyUpstreamProxy = "upstream_proxy"
	udpDenyResolve       = "resolve_failed"
	udpDenyLimit         = "destination_limit"
)

// udpRetryAfter is how long a denial caused by a transient failure (not
// ready, a transform error, or a failed lookup) is cached before the
// destination is decided again.
const udpRetryAfter = time.Second

// udpEnd is why an association ended. It is the cancel cause of the
// association's context.
type udpEnd string

func (e udpEnd) Error() string { return string(e) }

// nonPublicPrefixes are special-purpose ranges that netip has no predicate
// for. The IPv6 ones that embed an IPv4 address (IPv4-compatible, SIIT,
// NAT64, 6to4, and Teredo) may embed a private one.
var nonPublicPrefixes = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("192.0.0.0/24"),
	netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("240.0.0.0/4"),
	netip.MustParsePrefix("::/96"),
	netip.MustParsePrefix("::ffff:0:0:0/96"),
	netip.MustParsePrefix("64:ff9b::/96"),
	netip.MustParsePrefix("64:ff9b:1::/48"),
	netip.MustParsePrefix("100::/64"),
	netip.MustParsePrefix("2001::/32"),
	netip.MustParsePrefix("2001:db8::/32"),
	netip.MustParsePrefix("2002::/16"),
	netip.MustParsePrefix("fec0::/10"),
}

// isPublicUnicast reports whether a UDP datagram may be sent to addr. It
// refuses loopback, private, link-local (and so cloud metadata), multicast,
// and the special-purpose ranges above.
func isPublicUnicast(addr netip.Addr) bool {
	addr = addr.Unmap().WithZone("")
	if !addr.IsGlobalUnicast() || addr.IsPrivate() {
		return false
	}
	for _, p := range nonPublicPrefixes {
		if p.Contains(addr) {
			return false
		}
	}
	return true
}

// udpHeader is a parsed RFC 1928 section 7 request header. Exactly one of
// addr and host is set.
type udpHeader struct {
	frag byte
	addr netip.Addr
	host string
	port uint16
}

func (h udpHeader) target() string {
	if h.addr.IsValid() {
		return net.JoinHostPort(h.addr.String(), strconv.Itoa(int(h.port)))
	}
	return net.JoinHostPort(h.host, strconv.Itoa(int(h.port)))
}

var errUDPHeader = errors.New("malformed socks5 udp header")

// parseUDPHeader splits a client datagram into its header and payload. A
// domain that is an IP literal is treated as that IP, and IPv4-mapped IPv6
// addresses are unmapped, so policy sees one form of each address.
func parseUDPHeader(b []byte) (udpHeader, []byte, error) {
	if len(b) < 4 || b[0] != 0 || b[1] != 0 {
		return udpHeader{}, nil, errUDPHeader
	}
	h := udpHeader{frag: b[2]}
	rest := b[4:]
	switch b[3] {
	case 0x01:
		if len(rest) < 4+2 {
			return udpHeader{}, nil, errUDPHeader
		}
		h.addr = netip.AddrFrom4([4]byte(rest[:4]))
		rest = rest[4:]
	case 0x04:
		if len(rest) < 16+2 {
			return udpHeader{}, nil, errUDPHeader
		}
		h.addr = netip.AddrFrom16([16]byte(rest[:16])).Unmap()
		rest = rest[16:]
	case 0x03:
		if len(rest) < 1 || rest[0] == 0 || len(rest) < 1+int(rest[0])+2 {
			return udpHeader{}, nil, errUDPHeader
		}
		n := int(rest[0])
		h.host = string(rest[1 : 1+n])
		rest = rest[1+n:]
		if addr, err := netip.ParseAddr(h.host); err == nil {
			h.addr, h.host = addr.Unmap(), ""
		}
	default:
		return udpHeader{}, nil, errUDPHeader
	}
	h.port = binary.BigEndian.Uint16(rest)
	return h, rest[2:], nil
}

// appendSOCKS5Addr appends ATYP, ADDR, and PORT for addr. Replies and UDP
// headers share this encoding.
func appendSOCKS5Addr(dst []byte, addr netip.AddrPort) []byte {
	ip := addr.Addr().Unmap()
	if ip.Is4() {
		a := ip.As4()
		dst = append(dst, 0x01)
		dst = append(dst, a[:]...)
	} else {
		a := ip.As16()
		dst = append(dst, 0x04)
		dst = append(dst, a[:]...)
	}
	return binary.BigEndian.AppendUint16(dst, addr.Port())
}

// udpDecision is the cached verdict for one destination as the client named
// it. A valid dst means allowed. A non-zero retryAt marks a transient denial.
type udpDecision struct {
	dst     netip.AddrPort
	retryAt time.Time
}

// udpAssociation is one UDP ASSOCIATE. It lives as long as its SOCKS5
// control connection and relays between a client-facing socket and an
// upstream socket.
type udpAssociation struct {
	p        *Proxy
	cfg      config.UDP
	remote   string
	clientIP netip.Addr
	// wantPort is the source port the client declared, or 0 to learn it
	// from the first datagram.
	wantPort uint16
	relay    *net.UDPConn
	upstream *net.UDPConn

	// client is the pinned source of client datagrams. The client loop
	// writes it once; the upstream loop reads it.
	client atomic.Pointer[netip.AddrPort]

	// dests and limitAudited belong to the client loop.
	dests        map[string]udpDecision
	limitAudited bool

	// peers are the upstream addresses the client has sent to. Replies from
	// any other address are dropped.
	peersMu sync.RWMutex
	peers   map[netip.AddrPort]struct{}

	lastActive   atomic.Int64
	datagramsOut atomic.Int64
	datagramsIn  atomic.Int64
	bytesOut     atomic.Int64
	bytesIn      atomic.Int64
	drops        [numUDPDrops]atomic.Int64

	cancel context.CancelCauseFunc
}

// serveUDPAssociate runs a UDP ASSOCIATE request until the control
// connection closes, the association idles out, or the proxy shuts down.
// reqPort is the DST.PORT of the request. The requested address is ignored:
// datagrams must come from the control connection's IP.
func (p *Proxy) serveUDPAssociate(ctl net.Conn, br *bufio.Reader, reqPort uint16) error {
	started := time.Now()
	remote := ctl.RemoteAddr().String()
	ctlRemote, ok1 := ctl.RemoteAddr().(*net.TCPAddr)
	ctlLocal, ok2 := ctl.LocalAddr().(*net.TCPAddr)
	if !ok1 || !ok2 {
		if err := p.socks5Reply(ctl, 0x01); err != nil {
			return fmt.Errorf("write general-failure: %w", err)
		}
		return fmt.Errorf("udp associate on non-tcp connection")
	}
	clientIP := ctlRemote.AddrPort().Addr().Unmap()

	if !p.acquireUDPSlot(clientIP) {
		p.auditUDP(started, remote, udpMethodAssociate, "", transform.ActionReject, map[string]any{"reason": "association_limit"}, nil)
		if err := p.socks5Reply(ctl, 0x02); err != nil {
			return fmt.Errorf("write connection-not-allowed: %w", err)
		}
		return nil
	}
	defer p.releaseUDPSlot(clientIP)

	relay, err := net.ListenUDP("udp", &net.UDPAddr{IP: ctlLocal.IP})
	if err != nil {
		p.auditUDP(started, remote, udpMethodAssociate, "", transform.ActionReject, nil, err)
		return errors.Join(fmt.Errorf("udp relay listen: %w", err), p.socks5Reply(ctl, 0x01))
	}
	upstream, err := net.ListenUDP("udp", nil)
	if err != nil {
		_ = relay.Close() // never served; a close error changes nothing
		p.auditUDP(started, remote, udpMethodAssociate, "", transform.ActionReject, nil, err)
		return errors.Join(fmt.Errorf("udp upstream listen: %w", err), p.socks5Reply(ctl, 0x01))
	}

	ctx, cancel := context.WithCancelCause(p.shutdownCtx)
	a := &udpAssociation{
		p:        p,
		cfg:      p.udp,
		remote:   remote,
		clientIP: clientIP,
		wantPort: reqPort,
		relay:    relay,
		upstream: upstream,
		dests:    make(map[string]udpDecision),
		peers:    make(map[netip.AddrPort]struct{}),
		cancel:   cancel,
	}
	a.touch()
	context.AfterFunc(ctx, func() {
		// Closing unblocks every loop. The association is over, so a close
		// error changes nothing.
		_ = relay.Close()
		_ = upstream.Close()
		_ = ctl.Close()
	})
	defer cancel(nil)

	bound := relay.LocalAddr().(*net.UDPAddr).AddrPort()
	reply := appendSOCKS5Addr([]byte{0x05, 0x00, 0x00}, bound)
	if _, err := ctl.Write(reply); err != nil {
		a.auditSummary(started, bound, "control_closed")
		return fmt.Errorf("write udp associate reply: %w", err)
	}
	if err := ctl.SetReadDeadline(time.Time{}); err != nil {
		a.auditSummary(started, bound, "relay_error")
		return fmt.Errorf("clear socks5 deadline: %w", err)
	}
	p.logger.Debug("tunnel SOCKS5 UDP ASSOCIATE", slog.String("relay", bound.String()))

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		// The client sends nothing more on the control connection, so a
		// return means it is gone or the association already closed it.
		_, _ = io.Copy(io.Discard, br) // the return is the signal; its error adds nothing
		a.end("control_closed")
	}()
	go func() {
		defer wg.Done()
		a.upstreamLoop()
	}()
	a.clientLoop(ctx)
	wg.Wait()
	// A parent cancel (proxy shutdown) leaves no udpEnd cause.
	reason := udpEnd("shutdown")
	_ = errors.As(context.Cause(ctx), &reason) // reason keeps its default when absent
	a.auditSummary(started, bound, reason)
	return nil
}

// end cancels the association. The first reason is the one recorded.
func (a *udpAssociation) end(reason udpEnd) { a.cancel(reason) }

func (a *udpAssociation) touch() { a.lastActive.Store(time.Now().UnixNano()) }

// read reads one datagram, ending the association once no datagram has
// moved in either direction for the idle timeout.
func (a *udpAssociation) read(conn *net.UDPConn, buf []byte) (int, netip.AddrPort, bool) {
	idle := time.Duration(a.cfg.IdleTimeout)
	for {
		if err := conn.SetReadDeadline(time.Now().Add(idle)); err != nil {
			a.end("relay_error")
			return 0, netip.AddrPort{}, false
		}
		n, src, err := conn.ReadFromUDPAddrPort(buf)
		if err == nil {
			return n, netip.AddrPortFrom(src.Addr().Unmap(), src.Port()), true
		}
		if errors.Is(err, os.ErrDeadlineExceeded) {
			if time.Since(time.Unix(0, a.lastActive.Load())) < idle {
				continue
			}
			a.end("idle_timeout")
			return 0, netip.AddrPort{}, false
		}
		if !errors.Is(err, net.ErrClosed) {
			a.p.logger.Debug("udp relay read error", slog.String("error", err.Error()))
		}
		a.end("relay_error")
		return 0, netip.AddrPort{}, false
	}
}

func (a *udpAssociation) drop(why udpDrop) { a.drops[why].Add(1) }

// clientLoop relays client datagrams upstream.
func (a *udpAssociation) clientLoop(ctx context.Context) {
	buf := make([]byte, 64<<10)
	for {
		n, src, ok := a.read(a.relay, buf)
		if !ok {
			return
		}
		if !a.fromClient(src) {
			a.drop(dropForeignSource)
			continue
		}
		hdr, payload, err := parseUDPHeader(buf[:n])
		switch {
		case err != nil:
			a.drop(dropMalformed)
			continue
		case hdr.frag != 0:
			a.drop(dropFragment)
			continue
		case len(payload) > a.cfg.MaxDatagramBytes:
			a.drop(dropOversize)
			continue
		}
		dst, ok := a.destination(ctx, hdr)
		if !ok {
			a.drop(dropDenied)
			continue
		}
		a.peersMu.Lock()
		a.peers[dst] = struct{}{}
		a.peersMu.Unlock()
		if _, err := a.upstream.WriteToUDPAddrPort(payload, dst); err != nil {
			if errors.Is(err, net.ErrClosed) {
				return
			}
			a.p.logger.Debug("udp relay send error", slog.String("target", dst.String()), slog.String("error", err.Error()))
			continue
		}
		a.touch()
		a.datagramsOut.Add(1)
		a.bytesOut.Add(int64(len(payload)))
	}
}

// fromClient reports whether src is the association's client. The source
// IP must be the control connection's. The port is the declared one, or
// the first one seen.
func (a *udpAssociation) fromClient(src netip.AddrPort) bool {
	if src.Addr() != a.clientIP {
		return false
	}
	if pinned := a.client.Load(); pinned != nil {
		return *pinned == src
	}
	if a.wantPort != 0 && src.Port() != a.wantPort {
		return false
	}
	a.client.Store(&src)
	return true
}

// upstreamLoop relays replies from contacted destinations to the client.
func (a *udpAssociation) upstreamLoop() {
	buf := make([]byte, 64<<10)
	out := make([]byte, 0, udpHeaderMax+len(buf))
	for {
		n, src, ok := a.read(a.upstream, buf)
		if !ok {
			return
		}
		a.peersMu.RLock()
		_, known := a.peers[src]
		a.peersMu.RUnlock()
		client := a.client.Load()
		if !known || client == nil {
			a.drop(dropUnsolicited)
			continue
		}
		if n > a.cfg.MaxDatagramBytes {
			a.drop(dropOversize)
			continue
		}
		out = appendSOCKS5Addr(append(out[:0], 0, 0, 0), src)
		out = append(out, buf[:n]...)
		if _, err := a.relay.WriteToUDPAddrPort(out, *client); err != nil {
			if errors.Is(err, net.ErrClosed) {
				return
			}
			a.p.logger.Debug("udp relay reply error", slog.String("error", err.Error()))
			continue
		}
		a.touch()
		a.datagramsIn.Add(1)
		a.bytesIn.Add(int64(n))
	}
}

// destination returns the address to send hdr's datagram to, deciding and
// caching the verdict on first use. Each decision is audited once.
func (a *udpAssociation) destination(ctx context.Context, hdr udpHeader) (netip.AddrPort, bool) {
	key := hdr.target()
	now := time.Now()
	if d, ok := a.dests[key]; ok && (d.retryAt.IsZero() || now.Before(d.retryAt)) {
		return d.dst, d.dst.IsValid()
	}
	if _, ok := a.dests[key]; !ok && len(a.dests) >= maxUDPDestinations {
		if !a.limitAudited {
			a.limitAudited = true
			a.p.auditUDP(now, a.remote, udpMethodDatagram, key, transform.ActionReject, map[string]any{"reason": udpDenyLimit}, nil)
		}
		return netip.AddrPort{}, false
	}
	dst, reason, transient := a.decide(ctx, hdr)
	if reason != "" {
		a.p.auditUDP(now, a.remote, udpMethodDatagram, key, transform.ActionReject, map[string]any{"reason": reason}, nil)
	}
	d := udpDecision{dst: dst}
	if transient {
		d.retryAt = now.Add(udpRetryAfter)
	}
	a.dests[key] = d
	return d.dst, d.dst.IsValid()
}

// decide applies the UDP policy to one destination. It returns the address
// to send to, or an invalid one when denied. reason is set for a denial the
// pipeline did not audit. transient marks a denial worth deciding again.
// A domain is resolved only after the pipeline allows it, so the proxy never
// looks up a name the policy refuses.
func (a *udpAssociation) decide(ctx context.Context, hdr udpHeader) (dst netip.AddrPort, reason string, transient bool) {
	if !a.portAllowed(hdr.port) {
		return netip.AddrPort{}, udpDenyPort, false
	}
	if hdr.addr.IsValid() && !a.p.udpAddrAllowed(hdr.addr) {
		return netip.AddrPort{}, udpDenyAddress, false
	}
	target := hdr.target()
	if a.p.upstreamProxied(target) {
		return netip.AddrPort{}, udpDenyUpstreamProxy, false
	}
	switch a.p.checkUDPPolicy(ctx, a.remote, target) {
	case udpPolicyDeny:
		return netip.AddrPort{}, "", false
	case udpPolicyUnavailable:
		return netip.AddrPort{}, "", true
	}
	if hdr.addr.IsValid() {
		return netip.AddrPortFrom(hdr.addr, hdr.port), "", false
	}
	rctx, cancel := context.WithTimeout(ctx, a.p.handshakeTimeout())
	defer cancel()
	resolver := a.p.resolver
	if resolver == nil {
		resolver = net.DefaultResolver
	}
	addrs, err := resolver.LookupNetIP(rctx, "ip", hdr.host)
	if err != nil {
		a.p.logger.Debug("udp relay resolve error", slog.String("host", hdr.host), slog.String("error", err.Error()))
		return netip.AddrPort{}, udpDenyResolve, true
	}
	for _, addr := range addrs {
		addr = addr.Unmap()
		if a.p.udpAddrAllowed(addr) {
			return netip.AddrPortFrom(addr, hdr.port), "", false
		}
	}
	return netip.AddrPort{}, udpDenyAddress, false
}

type udpPolicy int

const (
	udpPolicyAllow udpPolicy = iota
	udpPolicyDeny
	udpPolicyUnavailable
)

// checkUDPPolicy runs the transform pipeline on a host-only synthetic
// request for target and audits the run. Unlike the CONNECT preflight, it
// is not a preflight: nothing checks the datagrams later, so rules with
// methods or paths must not match it.
func (p *Proxy) checkUDPPolicy(ctx context.Context, remote, target string) udpPolicy {
	host, _, _ := net.SplitHostPort(target)
	result := &transform.PipelineResult{
		Host:       target,
		Method:     udpMethodDatagram,
		RemoteAddr: remote,
		SNI:        host,
		Mode:       transform.ModeUDP,
	}
	pl, finish := p.beginPipelineRun(result, nil)
	defer finish()
	if !p.isReady() {
		markNotReady(result)
		return udpPolicyUnavailable
	}
	req := &http.Request{
		Host:       target,
		URL:        &url.URL{Host: target},
		Header:     http.Header{},
		RemoteAddr: remote,
		Proto:      "HTTP/1.1",
		ProtoMajor: 1,
		ProtoMinor: 1,
	}
	req.Body = transform.NewBufferedBody(http.NoBody, 0)
	tctx := &transform.TransformContext{Logger: p.logger, SNI: host, Mode: transform.ModeUDP}
	rejectResp, err := pl.ProcessRequest(ctx, tctx, req, &result.RequestTransforms)
	switch {
	case err != nil:
		result.StatusCode = http.StatusServiceUnavailable
		result.Err = err
		return udpPolicyUnavailable
	case rejectResp != nil:
		result.Action = transform.ShortCircuitAction(result.RequestTransforms)
		result.StatusCode = rejectResp.StatusCode
		return udpPolicyDeny
	}
	result.Action = transform.ActionContinue
	result.StatusCode = http.StatusOK
	return udpPolicyAllow
}

func (a *udpAssociation) portAllowed(port uint16) bool {
	for _, r := range a.cfg.Ports {
		if r.Contains(port) {
			return true
		}
	}
	return false
}

// auditSummary emits the association record: its lifetime, traffic, and
// every dropped datagram by reason.
func (a *udpAssociation) auditSummary(started time.Time, bound netip.AddrPort, end udpEnd) {
	dropped := map[string]int64{}
	for i := range a.drops {
		if n := a.drops[i].Load(); n > 0 {
			dropped[udpDropNames[i]] = n
		}
	}
	annotations := map[string]any{
		"relay":         bound.String(),
		"end":           string(end),
		"datagrams_out": a.datagramsOut.Load(),
		"datagrams_in":  a.datagramsIn.Load(),
		"bytes_out":     a.bytesOut.Load(),
		"bytes_in":      a.bytesIn.Load(),
		"destinations":  len(a.dests),
	}
	if len(dropped) > 0 {
		annotations["dropped"] = dropped
	}
	a.p.auditUDP(started, a.remote, udpMethodAssociate, "", transform.ActionContinue, annotations, nil)
}

// auditUDP emits one UDP relay record through the base pipeline's audit
// sinks, with a single "udp_relay" trace carrying annotations.
func (p *Proxy) auditUDP(started time.Time, remote, method, host string, action transform.TransformAction, annotations map[string]any, err error) {
	result := &transform.PipelineResult{
		Host:       host,
		Method:     method,
		RemoteAddr: remote,
		Mode:       transform.ModeUDP,
	}
	_, finish := p.beginPipelineRun(result, nil)
	result.StartedAt = started
	result.Action = action
	result.StatusCode = http.StatusOK
	if action == transform.ActionReject {
		result.StatusCode = http.StatusForbidden
	}
	result.Err = err
	result.RequestTransforms = []transform.TransformTrace{{
		Name:        "udp_relay",
		Action:      action,
		Duration:    time.Since(started),
		Err:         err,
		Annotations: annotations,
	}}
	finish()
}

// udpAddrAllowed applies the fixed public-address rule and the dialer's
// upstream_deny_cidrs rule to a UDP destination.
func (p *Proxy) udpAddrAllowed(addr netip.Addr) bool {
	return p.udpPublicAddr(addr) && p.guard.CheckAddr(addr) == nil
}

// upstreamProxied reports whether an upstream proxy applies to target for
// either scheme. The relay cannot send UDP through it, so such a destination
// is refused rather than sent around the operator's egress proxy. An error
// counts as proxied.
func (p *Proxy) upstreamProxied(target string) bool {
	if p.transport.Proxy == nil {
		return false
	}
	for _, scheme := range []string{"http", "https"} {
		u, err := p.transport.Proxy(&http.Request{URL: &url.URL{Scheme: scheme, Host: target}})
		if err != nil || u != nil {
			return true
		}
	}
	return false
}

func (p *Proxy) acquireUDPSlot(ip netip.Addr) bool {
	p.udpMu.Lock()
	defer p.udpMu.Unlock()
	if p.udpClients[ip] >= p.udp.MaxAssociationsPerClient {
		return false
	}
	p.udpClients[ip]++
	return true
}

func (p *Proxy) releaseUDPSlot(ip netip.Addr) {
	p.udpMu.Lock()
	defer p.udpMu.Unlock()
	if p.udpClients[ip]--; p.udpClients[ip] <= 0 {
		delete(p.udpClients, ip)
	}
}
