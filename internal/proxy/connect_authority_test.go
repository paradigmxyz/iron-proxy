package proxy

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/ironsh/iron-proxy/internal/transform"
)

func TestSameAuthority(t *testing.T) {
	cases := []struct {
		name          string
		inner, target string
		scheme        string
		want          bool
	}{
		{"exact host:port", "example.com:443", "example.com:443", "https", true},
		{"implicit https port", "example.com", "example.com:443", "https", true},
		{"implicit http port", "example.com", "example.com:80", "http", true},
		{"case insensitive", "Example.COM", "example.com:443", "https", true},
		{"nonstandard port match", "example.com:8443", "example.com:8443", "https", true},
		{"different host", "blocked.example.com", "allowed.example.com:443", "https", false},
		{"same host different port", "example.com:8443", "example.com:443", "https", false},
		{"implicit vs nonstandard", "example.com", "example.com:8443", "https", false},
		{"empty port rejected", "example.com:", "example.com:443", "https", false},
		{"ipv6 implicit port", "[2001:db8::1]", "[2001:db8::1]:443", "https", true},
		{"ipv6 both ports", "[2001:db8::1]:443", "[2001:db8::1]:443", "https", true},
		{"ipv6 loopback", "[::1]", "[::1]:443", "https", true},
		{"ipv6 different host", "[2001:db8::2]", "[2001:db8::1]:443", "https", false},
		{"ipv6 different port", "[2001:db8::1]:8443", "[2001:db8::1]:443", "https", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			require.Equal(t, tc.want, sameAuthority(tc.inner, tc.target, tc.scheme))
		})
	}
}

func TestTunnel_CONNECT_RejectsAuthorityMismatch(t *testing.T) {
	cases := []struct {
		name          string
		connectTarget string
		sni           string
		innerHost     string
	}{
		{
			name:          "different host with matching SNI and Host",
			connectTarget: "allowed.example.com:443",
			sni:           "other.example.com",
			innerHost:     "other.example.com",
		},
		{
			name:          "same host with different explicit port",
			connectTarget: "allowed.example.com:443",
			sni:           "allowed.example.com",
			innerHost:     "allowed.example.com:8443",
		},
		{
			name:          "same host with implicit port against nonstandard CONNECT",
			connectTarget: "allowed.example.com:8443",
			sni:           "allowed.example.com",
			innerHost:     "allowed.example.com",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p, tunnelAddr, caPool := startTunnelProxy(t, nil)

			var mu sync.Mutex
			var records []transform.PipelineResult
			p.pipeline.Load().SetAuditFunc(func(r *transform.PipelineResult) {
				mu.Lock()
				defer mu.Unlock()
				records = append(records, *r)
			})

			// The request must be refused before any upstream dial.
			p.transport = &http.Transport{
				DialContext: func(context.Context, string, string) (net.Conn, error) {
					return nil, errors.New("unexpected upstream dial")
				},
			}

			conn, err := net.DialTimeout("tcp", tunnelAddr, 5*time.Second)
			require.NoError(t, err)
			defer conn.Close()

			_, err = fmt.Fprintf(conn, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", tc.connectTarget, tc.connectTarget)
			require.NoError(t, err)
			resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
			require.NoError(t, err)
			require.NoError(t, resp.Body.Close())
			require.Equal(t, http.StatusOK, resp.StatusCode)

			tlsConn := tls.Client(conn, &tls.Config{RootCAs: caPool, ServerName: tc.sni})
			defer func() { _ = tlsConn.Close() }()
			require.NoError(t, tlsConn.Handshake())

			req, err := http.NewRequest(http.MethodGet, "https://"+tc.innerHost+"/", nil)
			require.NoError(t, err)
			req.Host = tc.innerHost
			require.NoError(t, req.Write(tlsConn))

			inner, err := http.ReadResponse(bufio.NewReader(tlsConn), req)
			require.NoError(t, err)
			require.NoError(t, inner.Body.Close())
			require.Equal(t, http.StatusBadRequest, inner.StatusCode)

			require.Eventually(t, func() bool {
				mu.Lock()
				defer mu.Unlock()
				return len(records) >= 2
			}, 2*time.Second, 10*time.Millisecond)

			mu.Lock()
			rec := records[len(records)-1]
			mu.Unlock()
			require.Equal(t, transform.ActionReject, rec.Action)
			require.Equal(t, http.StatusBadRequest, rec.StatusCode)
			require.Len(t, rec.RequestTransforms, 1)
			require.Equal(t, "request_validation", rec.RequestTransforms[0].Name)
			require.Equal(t, "connect_authority_mismatch", rec.RequestTransforms[0].Annotations["reason"])
		})
	}
}

func TestTunnel_CONNECT_AllowsMatchingNonStandardPort(t *testing.T) {
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer upstream.Close()

	p, tunnelAddr, caPool := startTunnelProxy(t, nil)

	var mu sync.Mutex
	var dialedAddr string
	p.transport = &http.Transport{
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, // test-only self-signed httptest TLS server
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			mu.Lock()
			dialedAddr = addr
			mu.Unlock()
			var d net.Dialer
			return d.DialContext(ctx, network, upstream.Listener.Addr().String())
		},
	}

	conn, err := net.DialTimeout("tcp", tunnelAddr, 5*time.Second)
	require.NoError(t, err)
	defer conn.Close()

	_, err = fmt.Fprintf(conn, "CONNECT k8s.example.com:6443 HTTP/1.1\r\nHost: k8s.example.com:6443\r\n\r\n")
	require.NoError(t, err)
	resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
	require.NoError(t, err)
	require.NoError(t, resp.Body.Close())
	require.Equal(t, http.StatusOK, resp.StatusCode)

	tlsConn := tls.Client(conn, &tls.Config{RootCAs: caPool, ServerName: "k8s.example.com"})
	defer func() { _ = tlsConn.Close() }()
	require.NoError(t, tlsConn.Handshake())

	req, err := http.NewRequest(http.MethodGet, "https://k8s.example.com:6443/api/v1/pods", nil)
	require.NoError(t, err)
	require.NoError(t, req.Write(tlsConn))

	inner, err := http.ReadResponse(bufio.NewReader(tlsConn), req)
	require.NoError(t, err)
	require.NoError(t, inner.Body.Close())
	require.Equal(t, http.StatusOK, inner.StatusCode)

	mu.Lock()
	gotAddr := dialedAddr
	mu.Unlock()
	require.Equal(t, "k8s.example.com:6443", gotAddr)
}
