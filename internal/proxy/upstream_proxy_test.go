package proxy

import (
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ironsh/iron-proxy/internal/dnsguard"
	"github.com/ironsh/iron-proxy/internal/transform"
	"github.com/ironsh/iron-proxy/internal/transform/allowlist"
	"github.com/stretchr/testify/require"
)

// TestBuildTransport_RoutesThroughUpstreamProxy proves that a non-nil
// proxyFunc causes the upstream transport to send plain-HTTP requests via the
// upstream proxy rather than dialing the origin directly.
func TestBuildTransport_RoutesThroughUpstreamProxy(t *testing.T) {
	// Origin the proxy would dial directly if no upstream proxy were used.
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "origin")
	}))
	defer origin.Close()

	// Fake upstream forward proxy: for plain HTTP it receives the full
	// absolute-URL request. Record that it was hit and answer directly.
	var proxied atomic.Int32
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		require.True(t, r.URL.IsAbs(), "upstream proxy should receive absolute-URI request, got %q", r.URL.String())
		proxied.Add(1)
		_, _ = io.WriteString(w, "via-proxy")
	}))
	defer upstream.Close()

	upstreamURL, err := url.Parse(upstream.URL)
	require.NoError(t, err)
	proxyFunc := func(*http.Request) (*url.URL, error) { return upstreamURL, nil }

	guard, err := dnsguard.New(nil)
	require.NoError(t, err)
	transport := buildTransport(nil, guard, 0, proxyFunc)
	defer transport.CloseIdleConnections()

	req, err := http.NewRequest(http.MethodGet, origin.URL, nil)
	require.NoError(t, err)
	resp, err := transport.RoundTrip(req)
	require.NoError(t, err)
	defer func() { _ = resp.Body.Close() }()

	body, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	require.Equal(t, "via-proxy", string(body))
	require.Equal(t, int32(1), proxied.Load(), "request should have traversed the upstream proxy")
}

// TestBuildTransport_NilProxyFuncDialsDirect confirms the default (no proxy)
// behavior is preserved: a nil proxyFunc dials the origin directly.
func TestBuildTransport_NilProxyFuncDialsDirect(t *testing.T) {
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "origin")
	}))
	defer origin.Close()

	guard, err := dnsguard.New(nil)
	require.NoError(t, err)
	transport := buildTransport(nil, guard, 0, nil)
	defer transport.CloseIdleConnections()

	req, err := http.NewRequest(http.MethodGet, origin.URL, nil)
	require.NoError(t, err)
	resp, err := transport.RoundTrip(req)
	require.NoError(t, err)
	defer func() { _ = resp.Body.Close() }()

	body, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	require.Equal(t, "origin", string(body))
}

// TestUpstreamProxy_DeniesGuardedTargets verifies that configuring an upstream
// HTTP proxy does not allow bypassing upstream_deny_cidrs to reach loopback,
// unspecified, or cloud metadata addresses.
func TestUpstreamProxy_DeniesGuardedTargets(t *testing.T) {
	var proxied atomic.Int32
	upstreamProxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		proxied.Add(1)
		_, _ = io.WriteString(w, "via-proxy")
	}))
	defer upstreamProxy.Close()

	upstreamProxyURL, err := url.Parse(upstreamProxy.URL)
	require.NoError(t, err)

	al, err := allowlist.New([]string{"*"}, []string{"0.0.0.0/0", "::/0"})
	require.NoError(t, err)
	pipeline := transform.NewPipeline([]transform.Transformer{al}, transform.BodyLimits{}, testLogger())

	var auditMu sync.Mutex
	var audits []transform.PipelineResult
	pipeline.SetAuditFunc(func(r *transform.PipelineResult) {
		auditMu.Lock()
		audits = append(audits, *r)
		auditMu.Unlock()
	})

	guard, err := dnsguard.New(dnsguard.DefaultDenyCIDRs)
	require.NoError(t, err)

	p := New(Options{
		HTTPAddr:      "127.0.0.1:0",
		Pipeline:      transform.NewPipelineHolder(pipeline),
		Guard:         guard,
		UpstreamProxy: func(*http.Request) (*url.URL, error) { return upstreamProxyURL, nil },
		Logger:        testLogger(),
	})

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	go func() { _ = p.httpServer.Serve(ln) }()
	t.Cleanup(func() { _ = p.httpServer.Close() })

	cases := []struct {
		name string
		host string
	}{
		{name: "loopback ipv4", host: "127.0.0.1"},
		{name: "imds ipv4", host: "169.254.169.254"},
		{name: "unspecified ipv4", host: "0.0.0.0"},
		{name: "localhost hostname", host: "localhost"},
	}

	client := &http.Client{Timeout: 5 * time.Second}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			before := len(audits)
			req, err := http.NewRequest(http.MethodGet, fmt.Sprintf("http://%s/secret", ln.Addr()), nil)
			require.NoError(t, err)
			req.Host = tc.host

			resp, err := client.Do(req)
			require.NoError(t, err)
			defer resp.Body.Close()

			require.Equal(t, http.StatusBadGateway, resp.StatusCode)
			require.Equal(t, int32(0), proxied.Load(), "denied target must never reach upstream proxy")

			auditMu.Lock()
			require.Len(t, audits, before+1)
			rec := audits[len(audits)-1]
			auditMu.Unlock()
			require.Error(t, rec.Err)
			require.True(t, dnsguard.IsDenyError(rec.Err), "expected DenyError, got %v", rec.Err)
		})
	}
}
