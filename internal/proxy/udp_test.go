package proxy

import (
	"bytes"
	"encoding/binary"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"slices"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/ironsh/iron-proxy/internal/config"
	"github.com/ironsh/iron-proxy/internal/dnsguard"
	"github.com/ironsh/iron-proxy/internal/transform"
)

var loopback4 = netip.MustParseAddr("127.0.0.1")

// udpEcho is a loopback UDP server that answers each datagram with
// "echo:" and the payload, and records what it received.
type udpEcho struct {
	addr netip.AddrPort
	mu   sync.Mutex
	got  [][]byte
	from netip.AddrPort
}

func startUDPEcho(t *testing.T) *udpEcho {
	t.Helper()
	conn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	require.NoError(t, err)
	t.Cleanup(func() { _ = conn.Close() })
	e := &udpEcho{addr: conn.LocalAddr().(*net.UDPAddr).AddrPort()}
	go func() {
		buf := make([]byte, 64<<10)
		for {
			n, src, err := conn.ReadFromUDPAddrPort(buf)
			if err != nil {
				return
			}
			e.mu.Lock()
			e.got = append(e.got, bytes.Clone(buf[:n]))
			e.from = src
			e.mu.Unlock()
			// The test reads the echo; a lost reply fails it there.
			_, _ = conn.WriteToUDPAddrPort(append([]byte("echo:"), buf[:n]...), src)
		}
	}()
	return e
}

// lastSource is where the last datagram came from: the relay's upstream
// socket.
func (e *udpEcho) lastSource() netip.AddrPort {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.from
}

func (e *udpEcho) received() [][]byte {
	e.mu.Lock()
	defer e.mu.Unlock()
	return slices.Clone(e.got)
}

type udpTestProxy struct {
	p      *Proxy
	addr   string
	audits chan *transform.PipelineResult
}

// startUDPProxy starts a tunnel listener with the UDP relay configured as
// cfg. The allowlist admits any IP and the name "localhost". The address
// rule also admits 127.0.0.1 so tests can relay to a loopback server, and
// is the production rule for every other address.
func startUDPProxy(t *testing.T, cfg config.UDP, configure ...func(*Proxy)) *udpTestProxy {
	t.Helper()
	return startUDPProxyWithAllowlist(t, cfg, `
domains: ["localhost"]
cidrs: ["0.0.0.0/0", "::/0"]
`, configure...)
}

func startUDPProxyWithAllowlist(t *testing.T, cfg config.UDP, allowlist string, configure ...func(*Proxy)) *udpTestProxy {
	t.Helper()
	allow := allowlistFromYAML(t, allowlist)
	tp := &udpTestProxy{audits: make(chan *transform.PipelineResult, 128)}
	hooks := append([]func(*Proxy){func(p *Proxy) {
		p.udp = cfg
		p.udpPublicAddr = func(a netip.Addr) bool { return a == loopback4 || isPublicUnicast(a) }
		p.pipeline.Load().SetAuditFunc(func(r *transform.PipelineResult) { tp.audits <- r })
	}}, configure...)
	tp.p, tp.addr, _ = startTunnelProxy(t, []transform.Transformer{allow}, hooks...)
	return tp
}

func udpConfig(ports ...config.PortRange) config.UDP {
	return config.UDP{
		Enabled:                  true,
		Ports:                    ports,
		MaxAssociationsPerClient: 4,
		MaxDatagramBytes:         1500,
		IdleTimeout:              config.Duration(time.Minute),
	}
}

func allPorts() config.PortRange { return config.PortRange{First: 1, Last: 65535} }

// waitAudit returns the first audit record that matches, failing after 5s.
func (tp *udpTestProxy) waitAudit(t *testing.T, match func(*transform.PipelineResult) bool) *transform.PipelineResult {
	t.Helper()
	deadline := time.After(5 * time.Second)
	for {
		select {
		case r := <-tp.audits:
			if match(r) {
				return r
			}
		case <-deadline:
			t.Fatal("no matching audit record")
			return nil
		}
	}
}

func udpReject(reason string) func(*transform.PipelineResult) bool {
	return func(r *transform.PipelineResult) bool {
		return r.Method == udpMethodDatagram && r.Action == transform.ActionReject &&
			len(r.RequestTransforms) == 1 && r.RequestTransforms[0].Annotations["reason"] == reason
	}
}

func isAssociationSummary(r *transform.PipelineResult) bool {
	return r.Method == udpMethodAssociate && r.Action == transform.ActionContinue
}

// socks5Associate sends a UDP ASSOCIATE request and returns the control
// connection and the reply code. On success it also returns the relay
// address from the reply.
func socks5Associate(t *testing.T, tunnelAddr string) (net.Conn, byte, netip.AddrPort) {
	t.Helper()
	conn, err := net.DialTimeout("tcp", tunnelAddr, 5*time.Second)
	require.NoError(t, err)
	t.Cleanup(func() { _ = conn.Close() })
	require.NoError(t, conn.SetDeadline(time.Now().Add(5*time.Second)))

	_, err = conn.Write([]byte{0x05, 0x01, 0x00})
	require.NoError(t, err)
	auth := make([]byte, 2)
	_, err = io.ReadFull(conn, auth)
	require.NoError(t, err)
	require.Equal(t, []byte{0x05, 0x00}, auth)

	_, err = conn.Write([]byte{0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
	require.NoError(t, err)
	reply := make([]byte, 10)
	_, err = io.ReadFull(conn, reply)
	require.NoError(t, err)
	require.Equal(t, byte(0x05), reply[0])
	require.NoError(t, conn.SetDeadline(time.Time{}))
	if reply[1] != 0x00 {
		return conn, reply[1], netip.AddrPort{}
	}
	require.Equal(t, byte(0x01), reply[3], "relay bound on the IPv4 control address")
	relay := netip.AddrPortFrom(netip.AddrFrom4([4]byte(reply[4:8])), binary.BigEndian.Uint16(reply[8:10]))
	return conn, 0x00, relay
}

// udpClient is the client side of an association.
type udpClient struct {
	t     *testing.T
	conn  *net.UDPConn
	relay netip.AddrPort
}

func newUDPClient(t *testing.T, relay netip.AddrPort) *udpClient {
	t.Helper()
	conn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	require.NoError(t, err)
	t.Cleanup(func() { _ = conn.Close() })
	return &udpClient{t: t, conn: conn, relay: relay}
}

func ipHeader(frag byte, dst netip.AddrPort) []byte {
	return appendSOCKS5Addr([]byte{0, 0, frag}, dst)
}

func domainHeader(host string, port uint16) []byte {
	b := append([]byte{0, 0, 0, 0x03, byte(len(host))}, host...)
	return binary.BigEndian.AppendUint16(b, port)
}

func (c *udpClient) send(header, payload []byte) {
	c.t.Helper()
	_, err := c.conn.WriteToUDPAddrPort(append(bytes.Clone(header), payload...), c.relay)
	require.NoError(c.t, err)
}

// recv returns the next datagram's source and payload from the relay.
func (c *udpClient) recv() (netip.AddrPort, []byte) {
	c.t.Helper()
	require.NoError(c.t, c.conn.SetReadDeadline(time.Now().Add(5*time.Second)))
	buf := make([]byte, 64<<10)
	n, src, err := c.conn.ReadFromUDPAddrPort(buf)
	require.NoError(c.t, err)
	require.Equal(c.t, c.relay, src)
	hdr, payload, err := parseUDPHeader(buf[:n])
	require.NoError(c.t, err)
	return netip.AddrPortFrom(hdr.addr, hdr.port), payload
}

// expectSilence asserts that nothing arrives from the relay for a moment.
func (c *udpClient) expectSilence() {
	c.t.Helper()
	require.NoError(c.t, c.conn.SetReadDeadline(time.Now().Add(200*time.Millisecond)))
	_, _, err := c.conn.ReadFromUDPAddrPort(make([]byte, 1500))
	require.ErrorIs(c.t, err, os.ErrDeadlineExceeded)
}

func TestSOCKS5UDP_OffByDefault(t *testing.T) {
	_, tunnelAddr, _ := startTunnelProxy(t, nil)
	_, code, _ := socks5Associate(t, tunnelAddr)
	require.Equal(t, byte(0x07), code, "command not supported")
}

func TestSOCKS5UDP_RelaysToAllowedDestination(t *testing.T) {
	echo := startUDPEcho(t)
	tp := startUDPProxy(t, udpConfig(allPorts()))
	_, code, relay := socks5Associate(t, tp.addr)
	require.Equal(t, byte(0x00), code)
	c := newUDPClient(t, relay)

	c.send(ipHeader(0, echo.addr), []byte("by-ip"))
	src, payload := c.recv()
	require.Equal(t, echo.addr, src)
	require.Equal(t, "echo:by-ip", string(payload))

	c.send(domainHeader("localhost", echo.addr.Port()), []byte("by-name"))
	src, payload = c.recv()
	require.Equal(t, echo.addr, src)
	require.Equal(t, "echo:by-name", string(payload))

	allowed := tp.waitAudit(t, func(r *transform.PipelineResult) bool {
		return r.Method == udpMethodDatagram && r.Host == echo.addr.String()
	})
	require.Equal(t, transform.ActionContinue, allowed.Action)
}

func TestSOCKS5UDP_DeniedDestinations(t *testing.T) {
	tests := []struct {
		name   string
		header []byte
		match  func(*transform.PipelineResult) bool
	}{
		{"private IPv4", ipHeader(0, netip.MustParseAddrPort("10.0.0.1:3478")), udpReject(udpDenyAddress)},
		{"metadata IPv4", ipHeader(0, netip.MustParseAddrPort("169.254.169.254:80")), udpReject(udpDenyAddress)},
		{"metadata IPv6", ipHeader(0, netip.MustParseAddrPort("[fd00:ec2::254]:80")), udpReject(udpDenyAddress)},
		{"IPv4-mapped private", ipHeader(0, netip.MustParseAddrPort("[::ffff:192.168.1.1]:53")), udpReject(udpDenyAddress)},
		{"loopback other than the test server", ipHeader(0, netip.MustParseAddrPort("127.0.0.2:53")), udpReject(udpDenyAddress)},
		{"private IP as a domain", domainHeader("10.1.2.3", 53), udpReject(udpDenyAddress)},
		{"unlisted name", domainHeader("blocked.example", 3478), func(r *transform.PipelineResult) bool {
			return r.Method == udpMethodDatagram && r.Host == "blocked.example:3478" &&
				r.Action == transform.ActionReject && r.RequestTransforms[0].Name == "allowlist"
		}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			tp := startUDPProxy(t, udpConfig(allPorts()))
			_, code, relay := socks5Associate(t, tp.addr)
			require.Equal(t, byte(0x00), code)
			c := newUDPClient(t, relay)
			c.send(tc.header, []byte("x"))
			tp.waitAudit(t, tc.match)
			c.expectSilence()
		})
	}
}

// A name the allowlist admits is still refused when it resolves only to
// addresses the relay must not reach.
func TestSOCKS5UDP_NameResolvingToLoopbackDenied(t *testing.T) {
	echo := startUDPEcho(t)
	tp := startUDPProxy(t, udpConfig(allPorts()), func(p *Proxy) { p.udpPublicAddr = isPublicUnicast })
	_, code, relay := socks5Associate(t, tp.addr)
	require.Equal(t, byte(0x00), code)
	c := newUDPClient(t, relay)

	c.send(domainHeader("localhost", echo.addr.Port()), []byte("x"))
	tp.waitAudit(t, udpReject(udpDenyAddress))
	c.expectSilence()
	require.Empty(t, echo.received())
}

func TestSOCKS5UDP_DeniedPort(t *testing.T) {
	echo := startUDPEcho(t)
	other := config.PortRange{First: echo.addr.Port() + 1, Last: echo.addr.Port() + 1}
	tp := startUDPProxy(t, udpConfig(other))
	_, code, relay := socks5Associate(t, tp.addr)
	require.Equal(t, byte(0x00), code)
	c := newUDPClient(t, relay)

	c.send(ipHeader(0, echo.addr), []byte("x"))
	tp.waitAudit(t, udpReject(udpDenyPort))
	c.expectSilence()
	require.Empty(t, echo.received())
}

func TestSOCKS5UDP_UpstreamDenyCIDRsApply(t *testing.T) {
	echo := startUDPEcho(t)
	guard, err := dnsguard.New([]string{"127.0.0.0/8"})
	require.NoError(t, err)
	tp := startUDPProxy(t, udpConfig(allPorts()), func(p *Proxy) { p.guard = guard })
	_, code, relay := socks5Associate(t, tp.addr)
	require.Equal(t, byte(0x00), code)
	c := newUDPClient(t, relay)

	c.send(ipHeader(0, echo.addr), []byte("x"))
	tp.waitAudit(t, udpReject(udpDenyAddress))
	c.expectSilence()
	require.Empty(t, echo.received())
}

func TestSOCKS5UDP_UpstreamProxyDenied(t *testing.T) {
	echo := startUDPEcho(t)
	tp := startUDPProxy(t, udpConfig(allPorts()), func(p *Proxy) {
		// Only http_proxy is set: UDP must not go around it either.
		p.transport.Proxy = func(r *http.Request) (*url.URL, error) {
			if r.URL.Scheme != "http" {
				return nil, nil
			}
			return &url.URL{Scheme: "http", Host: "corp-proxy:3128"}, nil
		}
	})
	_, code, relay := socks5Associate(t, tp.addr)
	require.Equal(t, byte(0x00), code)
	c := newUDPClient(t, relay)

	c.send(ipHeader(0, echo.addr), []byte("x"))
	tp.waitAudit(t, udpReject(udpDenyUpstreamProxy))
	c.expectSilence()
	require.Empty(t, echo.received())
}

// A rule limited to methods or paths admits HTTP requests, which are checked
// inside the tunnel. It must not admit raw datagrams, which are not.
func TestSOCKS5UDP_MethodOrPathRuleDoesNotAdmitUDP(t *testing.T) {
	echo := startUDPEcho(t)
	tp := startUDPProxyWithAllowlist(t, udpConfig(allPorts()), `
rules:
  - host: "127.0.0.1"
    methods: ["GET"]
  - host: "localhost"
    paths: ["/only-this"]
`)
	_, code, relay := socks5Associate(t, tp.addr)
	require.Equal(t, byte(0x00), code)
	c := newUDPClient(t, relay)

	c.send(ipHeader(0, echo.addr), []byte("by-ip"))
	tp.waitAudit(t, func(r *transform.PipelineResult) bool {
		return r.Method == udpMethodDatagram && r.Host == echo.addr.String() && r.Action == transform.ActionReject
	})
	c.send(domainHeader("localhost", echo.addr.Port()), []byte("by-name"))
	tp.waitAudit(t, func(r *transform.PipelineResult) bool {
		return r.Method == udpMethodDatagram && r.Host == "localhost:"+strconv.Itoa(int(echo.addr.Port())) && r.Action == transform.ActionReject
	})
	c.expectSilence()
	require.Empty(t, echo.received())
}

// A denial from a transient failure is not kept for the association. Once
// the proxy is ready, the same destination is decided again.
func TestSOCKS5UDP_NotReadyDenialIsRetried(t *testing.T) {
	echo := startUDPEcho(t)
	var ready atomic.Bool
	tp := startUDPProxy(t, udpConfig(allPorts()), func(p *Proxy) { p.ready = ready.Load })
	_, code, relay := socks5Associate(t, tp.addr)
	require.Equal(t, byte(0x00), code)
	c := newUDPClient(t, relay)

	c.send(ipHeader(0, echo.addr), []byte("early"))
	tp.waitAudit(t, func(r *transform.PipelineResult) bool {
		return r.Method == udpMethodDatagram && r.StatusCode == http.StatusServiceUnavailable
	})
	ready.Store(true)
	time.Sleep(udpRetryAfter)
	c.send(ipHeader(0, echo.addr), []byte("late"))
	_, payload := c.recv()
	require.Equal(t, "echo:late", string(payload))
	require.Equal(t, [][]byte{[]byte("late")}, echo.received())
}

// Dropped datagrams never reach the destination. Each case is followed by
// a datagram that is relayed, so its echo proves the dropped one was
// already handled, and the association record counts the drop.
func TestSOCKS5UDP_DropsBadDatagrams(t *testing.T) {
	tests := []struct {
		name   string
		send   func(c *udpClient, dst netip.AddrPort)
		reason string
	}{
		{"fragment", func(c *udpClient, dst netip.AddrPort) { c.send(ipHeader(1, dst), []byte("frag")) }, "fragment"},
		{"oversize", func(c *udpClient, dst netip.AddrPort) { c.send(ipHeader(0, dst), make([]byte, 22)) }, "oversize"},
		{"malformed", func(c *udpClient, _ netip.AddrPort) { c.send([]byte{0, 0, 0, 0x09}, []byte("bad atyp")) }, "malformed"},
		{"foreign source", func(c *udpClient, dst netip.AddrPort) {
			intruder := newUDPClient(c.t, c.relay)
			intruder.send(ipHeader(0, dst), []byte("intruder"))
		}, "foreign_source"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			echo := startUDPEcho(t)
			cfg := udpConfig(allPorts())
			// The last echo is exactly this size, so it is relayed.
			cfg.MaxDatagramBytes = 21
			tp := startUDPProxy(t, cfg)
			ctl, code, relay := socks5Associate(t, tp.addr)
			require.Equal(t, byte(0x00), code)
			c := newUDPClient(t, relay)

			// Pin the client's source address first.
			c.send(ipHeader(0, echo.addr), []byte("first"))
			_, payload := c.recv()
			require.Equal(t, "echo:first", string(payload))

			tc.send(c, echo.addr)
			c.send(ipHeader(0, echo.addr), make([]byte, 16))
			_, payload = c.recv()
			require.Equal(t, append([]byte("echo:"), make([]byte, 16)...), payload)
			require.Equal(t, [][]byte{[]byte("first"), make([]byte, 16)}, echo.received())

			require.NoError(t, ctl.Close())
			summary := tp.waitAudit(t, isAssociationSummary)
			require.Equal(t, map[string]int64{tc.reason: 1}, summary.RequestTransforms[0].Annotations["dropped"])
		})
	}
}

// Only destinations the client has sent to may answer it.
func TestSOCKS5UDP_DropsUnsolicitedReplies(t *testing.T) {
	echo := startUDPEcho(t)
	tp := startUDPProxy(t, udpConfig(allPorts()))
	ctl, code, relay := socks5Associate(t, tp.addr)
	require.Equal(t, byte(0x00), code)
	c := newUDPClient(t, relay)
	c.send(ipHeader(0, echo.addr), []byte("first"))
	_, payload := c.recv()
	require.Equal(t, "echo:first", string(payload))

	stranger, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	require.NoError(t, err)
	t.Cleanup(func() { _ = stranger.Close() })
	_, err = stranger.WriteToUDPAddrPort([]byte("unsolicited"), echo.lastSource())
	require.NoError(t, err)

	c.send(ipHeader(0, echo.addr), []byte("second"))
	_, payload = c.recv()
	require.Equal(t, "echo:second", string(payload))

	require.NoError(t, ctl.Close())
	summary := tp.waitAudit(t, isAssociationSummary)
	require.Equal(t, map[string]int64{"unsolicited": 1}, summary.RequestTransforms[0].Annotations["dropped"])
}

func TestSOCKS5UDP_ClosesWithControlConnection(t *testing.T) {
	echo := startUDPEcho(t)
	cfg := udpConfig(allPorts())
	cfg.MaxAssociationsPerClient = 1
	tp := startUDPProxy(t, cfg)
	ctl, code, relay := socks5Associate(t, tp.addr)
	require.Equal(t, byte(0x00), code)
	c := newUDPClient(t, relay)
	c.send(ipHeader(0, echo.addr), []byte("before"))
	_, payload := c.recv()
	require.Equal(t, "echo:before", string(payload))

	require.NoError(t, ctl.Close())
	summary := tp.waitAudit(t, isAssociationSummary)
	ann := summary.RequestTransforms[0].Annotations
	require.Equal(t, "control_closed", ann["end"])
	require.Equal(t, int64(1), ann["datagrams_out"])
	require.Equal(t, int64(1), ann["datagrams_in"])

	c.send(ipHeader(0, echo.addr), []byte("after"))
	c.expectSilence()
	require.Equal(t, [][]byte{[]byte("before")}, echo.received())

	// The client's only slot is freed once the association returns.
	require.Eventually(t, func() bool {
		_, code, _ := socks5Associate(t, tp.addr)
		return code == 0x00
	}, 5*time.Second, 20*time.Millisecond)
}

func TestSOCKS5UDP_AssociationLimitPerClient(t *testing.T) {
	cfg := udpConfig(allPorts())
	cfg.MaxAssociationsPerClient = 1
	tp := startUDPProxy(t, cfg)
	_, code, _ := socks5Associate(t, tp.addr)
	require.Equal(t, byte(0x00), code)

	_, code, _ = socks5Associate(t, tp.addr)
	require.Equal(t, byte(0x02), code, "connection not allowed by ruleset")
	tp.waitAudit(t, func(r *transform.PipelineResult) bool {
		return r.Method == udpMethodAssociate && r.Action == transform.ActionReject &&
			r.RequestTransforms[0].Annotations["reason"] == "association_limit"
	})
}

func TestSOCKS5UDP_IdleTimeoutClosesControlConnection(t *testing.T) {
	cfg := udpConfig(allPorts())
	cfg.IdleTimeout = config.Duration(200 * time.Millisecond)
	tp := startUDPProxy(t, cfg)
	ctl, code, _ := socks5Associate(t, tp.addr)
	require.Equal(t, byte(0x00), code)

	require.NoError(t, ctl.SetReadDeadline(time.Now().Add(5*time.Second)))
	_, err := ctl.Read(make([]byte, 1))
	require.ErrorIs(t, err, io.EOF, "the proxy closed the control connection")
	summary := tp.waitAudit(t, isAssociationSummary)
	require.Equal(t, "idle_timeout", summary.RequestTransforms[0].Annotations["end"])
}

func TestParseUDPHeader(t *testing.T) {
	tests := []struct {
		name        string
		in          []byte
		wantErr     bool
		wantAddr    string
		wantHost    string
		wantPort    uint16
		wantFrag    byte
		wantPayload string
	}{
		{name: "ipv4", in: []byte{0, 0, 0, 1, 1, 2, 3, 4, 0, 53, 'h', 'i'}, wantAddr: "1.2.3.4", wantPort: 53, wantPayload: "hi"},
		{name: "ipv6", in: append(append([]byte{0, 0, 0, 4}, netip.MustParseAddr("2001:db8::1").AsSlice()...), 1, 0), wantAddr: "2001:db8::1", wantPort: 256},
		{name: "ipv4-mapped ipv6 unmapped", in: append(append([]byte{0, 0, 0, 4}, netip.MustParseAddr("::ffff:10.0.0.1").AsSlice()...), 0, 80), wantAddr: "10.0.0.1", wantPort: 80},
		{name: "domain", in: append(domainHeader("example.com", 443), 'x'), wantHost: "example.com", wantPort: 443, wantPayload: "x"},
		{name: "domain holding an IP literal", in: domainHeader("::ffff:127.0.0.1", 9), wantAddr: "127.0.0.1", wantPort: 9},
		{name: "fragment kept for the caller", in: []byte{0, 0, 2, 1, 1, 2, 3, 4, 0, 1}, wantAddr: "1.2.3.4", wantPort: 1, wantFrag: 2},
		{name: "too short", in: []byte{0, 0, 0}, wantErr: true},
		{name: "reserved bytes set", in: []byte{0, 1, 0, 1, 1, 2, 3, 4, 0, 53}, wantErr: true},
		{name: "unknown address type", in: []byte{0, 0, 0, 9, 1, 2, 3, 4, 0, 53}, wantErr: true},
		{name: "truncated ipv4", in: []byte{0, 0, 0, 1, 1, 2, 3, 4, 0}, wantErr: true},
		{name: "truncated ipv6", in: []byte{0, 0, 0, 4, 1, 2, 3, 4}, wantErr: true},
		{name: "empty domain", in: []byte{0, 0, 0, 3, 0, 0, 53}, wantErr: true},
		{name: "truncated domain", in: []byte{0, 0, 0, 3, 5, 'a', 'b', 0, 53}, wantErr: true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			hdr, payload, err := parseUDPHeader(tc.in)
			if tc.wantErr {
				require.Error(t, err)
				return
			}
			require.NoError(t, err)
			if tc.wantAddr != "" {
				require.Equal(t, netip.MustParseAddr(tc.wantAddr), hdr.addr)
			} else {
				require.False(t, hdr.addr.IsValid())
			}
			require.Equal(t, tc.wantHost, hdr.host)
			require.Equal(t, tc.wantPort, hdr.port)
			require.Equal(t, tc.wantFrag, hdr.frag)
			require.Equal(t, tc.wantPayload, string(payload))
		})
	}
}

func TestIsPublicUnicast(t *testing.T) {
	tests := []struct {
		addr string
		want bool
	}{
		{"1.1.1.1", true},
		{"2606:4700::1111", true},
		{"::ffff:1.1.1.1", true},
		{"10.0.0.1", false},
		{"172.16.0.1", false},
		{"192.168.0.1", false},
		{"127.0.0.1", false},
		{"::1", false},
		{"169.254.169.254", false},
		{"fe80::1", false},
		{"fd00:ec2::254", false},
		{"fd20:ce::254", false},
		{"100.64.0.1", false},
		{"0.1.2.3", false},
		{"0.0.0.0", false},
		{"::", false},
		{"224.0.0.1", false},
		{"ff02::1", false},
		{"255.255.255.255", false},
		{"240.0.0.1", false},
		{"::ffff:10.0.0.1", false},
		{"64:ff9b::a00:1", false},
		{"2002:a00:1::", false},
		{"::127.0.0.1", false},
		{"::a9fe:a9fe", false},
		{"::ffff:0:a00:1", false},
		{"fec0::1", false},
		{"100::1", false},
		{"2001::1", false},
		{"2001:db8::1", false},
	}
	for _, tc := range tests {
		t.Run(tc.addr, func(t *testing.T) {
			require.Equal(t, tc.want, isPublicUnicast(netip.MustParseAddr(tc.addr)))
		})
	}
}
