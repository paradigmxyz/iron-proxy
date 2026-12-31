package proxy

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httptrace"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"testing/iotest"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/ironsh/iron-proxy/internal/hostmatch"
	"github.com/ironsh/iron-proxy/internal/mcp"
	"github.com/ironsh/iron-proxy/internal/transform"
)

const completeResponse = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"

// startScriptedUpstream answers /complete with completeResponse and every other
// path with raw. It closes the connection after raw if cut is set. The counter
// holds the number of requests for raw.
func startScriptedUpstream(t *testing.T, raw string, cut bool) (string, *atomic.Int32) {
	t.Helper()
	var hits atomic.Int32
	addr := startAcceptLoop(t, func(conn net.Conn) {
		defer conn.Close()
		br := bufio.NewReader(conn)
		for {
			req, err := http.ReadRequest(br)
			if err != nil {
				return // the proxy closed the connection
			}
			_, _ = io.Copy(io.Discard, req.Body) // a failed read shows up in the next ReadRequest
			if req.URL.Path == "/complete" {
				_, _ = io.WriteString(conn, completeResponse) // a failed write fails the client's assertions
				continue
			}
			hits.Add(1)
			_, _ = io.WriteString(conn, raw) // a failed write fails the client's assertions
			if cut {
				return
			}
		}
	})
	return addr, &hits
}

// auditTo makes p send its audit records to the returned channel, except those
// for CONNECT itself.
func auditTo(p *Proxy) <-chan transform.PipelineResult {
	records := make(chan transform.PipelineResult, 8)
	p.pipeline.Load().SetAuditFunc(func(r *transform.PipelineResult) {
		if r.Method != http.MethodConnect {
			records <- *r
		}
	})
	return records
}

func nextAudit(t *testing.T, records <-chan transform.PipelineResult) transform.PipelineResult {
	t.Helper()
	select {
	case r := <-records:
		return r
	case <-time.After(5 * time.Second):
		require.FailNow(t, "no audit record")
		return transform.PipelineResult{}
	}
}

// fetch sends req and returns the response, its body, the body read error and
// whether the request went out on a reused connection.
func fetch(t *testing.T, client *http.Client, req *http.Request) (*http.Response, string, error, bool) {
	t.Helper()
	var reused bool
	req = req.WithContext(httptrace.WithClientTrace(req.Context(), &httptrace.ClientTrace{
		GotConn: func(info httptrace.GotConnInfo) { reused = info.Reused },
	}))
	resp, err := client.Do(req)
	require.NoError(t, err)
	defer resp.Body.Close()
	body, readErr := io.ReadAll(resp.Body)
	return resp, string(body), readErr, reused
}

func proxyRequest(t *testing.T, method, proxyAddr, upstreamAddr, path, body string) *http.Request {
	t.Helper()
	req, err := http.NewRequest(method, "http://"+proxyAddr+path, strings.NewReader(body))
	require.NoError(t, err)
	req.Host = upstreamAddr
	return req
}

func newTestClient(t *testing.T, tr *http.Transport) *http.Client {
	t.Helper()
	t.Cleanup(tr.CloseIdleConnections)
	return &http.Client{Transport: tr, Timeout: 10 * time.Second}
}

func TestHTTPProxy_TruncatedUpstreamResponse(t *testing.T) {
	const event = "data: {\"jsonrpc\":\"2.0\",\"method\":\"ping\"}\n\n"
	policy, err := mcp.Compile(mcp.Config{Servers: []mcp.ServerConfig{{
		Name:  "test",
		Rules: []hostmatch.RuleConfig{{Host: "127.0.0.1", Paths: []string{"/mcp"}}},
		Tools: []mcp.ToolConfig{{Name: "search"}},
	}}})
	require.NoError(t, err)

	cases := []struct {
		name       string
		method     string
		path       string
		header     http.Header
		body       string
		raw        string
		wantStatus int
		wantBody   string
	}{
		{
			name:       "chunked",
			raw:        "HTTP/1.1 206 Partial Content\r\nTransfer-Encoding: chunked\r\n\r\n7\r\npartial\r\n",
			wantStatus: http.StatusPartialContent,
			wantBody:   "partial",
		},
		{
			name:       "chunked with declared trailer",
			raw:        "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nTrailer: X-Test\r\n\r\n7\r\npartial\r\n",
			wantStatus: http.StatusOK,
			wantBody:   "partial",
		},
		{
			name:       "small content-length",
			raw:        "HTTP/1.1 201 Created\r\nContent-Length: 100\r\n\r\npartial",
			wantStatus: http.StatusCreated,
			wantBody:   "partial",
		},
		{
			name:       "refused websocket upgrade",
			header:     http.Header{"Connection": {"Upgrade"}, "Upgrade": {"websocket"}},
			raw:        "HTTP/1.1 403 Forbidden\r\nTransfer-Encoding: chunked\r\n\r\n7\r\npartial\r\n",
			wantStatus: http.StatusForbidden,
			wantBody:   "partial",
		},
		{
			name:       "mcp sse",
			method:     http.MethodPost,
			path:       "/mcp",
			header:     http.Header{"Content-Type": {"application/json"}},
			body:       `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"search"}}`,
			raw:        "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\n\r\n29\r\n" + event + "\r\n7\r\ndata: {\r\n",
			wantStatus: http.StatusOK,
			wantBody:   event,
		},
	}
	require.Len(t, event, 0x29, "chunk size in the mcp sse case")

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			upstreamAddr, hits := startScriptedUpstream(t, tc.raw, true)
			p, proxyAddr := startHTTPProxyWithMCP(t, policy, nil)
			records := auditTo(p)
			client := newTestClient(t, &http.Transport{})

			// Go clients resend a request that fails on a reused connection
			// before any response byte arrives, so warm the connection first.
			_, body, readErr, _ := fetch(t, client, proxyRequest(t, http.MethodGet, proxyAddr, upstreamAddr, "/complete", ""))
			require.NoError(t, readErr)
			require.Equal(t, "ok", body)
			require.NoError(t, nextAudit(t, records).Err)

			req := proxyRequest(t, tc.method, proxyAddr, upstreamAddr, tc.path, tc.body)
			for name, values := range tc.header {
				req.Header[name] = values
			}
			resp, body, readErr, reused := fetch(t, client, req)
			// net/http dials a new connection for an upgrade request.
			require.Equal(t, tc.header.Get("Upgrade") == "", reused)
			require.ErrorIs(t, readErr, io.ErrUnexpectedEOF)
			require.Equal(t, tc.wantStatus, resp.StatusCode)
			require.Equal(t, tc.wantBody, body)
			require.Empty(t, resp.Trailer.Get("X-Test"))
			require.EqualValues(t, 1, hits.Load())

			record := nextAudit(t, records)
			require.Equal(t, tc.wantStatus, record.StatusCode)
			require.ErrorIs(t, record.Err, io.ErrUnexpectedEOF)
			require.False(t, record.ClientCanceled)
			var log bytes.Buffer
			transform.NewAuditLogger(slog.New(slog.NewTextHandler(&log, nil)))(&record)
			require.Contains(t, log.String(), "level=ERROR")
			require.Contains(t, log.String(), "audit.action=error")

			// The next record belongs to the next request, so the cut response
			// had exactly one.
			_, _, readErr, _ = fetch(t, client, proxyRequest(t, http.MethodGet, proxyAddr, upstreamAddr, "/complete", ""))
			require.NoError(t, readErr)
			require.Equal(t, "/complete", nextAudit(t, records).Path)
		})
	}
}

func TestTunnel_CONNECT_TruncatedUpstreamResponse(t *testing.T) {
	cases := []struct {
		name          string
		upstreamHTTP2 bool
		clientHTTP2   bool
		wantClientErr string
		wantAuditErr  string
	}{
		{name: "h1 client", wantClientErr: "unexpected EOF", wantAuditErr: "unexpected EOF"},
		{name: "h2 client", clientHTTP2: true, wantClientErr: "INTERNAL_ERROR", wantAuditErr: "unexpected EOF"},
		{name: "h1 client and h2 upstream", upstreamHTTP2: true, wantClientErr: "unexpected EOF", wantAuditErr: "INTERNAL_ERROR"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			upstream := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				_, _ = io.WriteString(w, "partial") // a failed write fails the client's assertions
				if r.URL.Path == "/cut" {
					w.(http.Flusher).Flush()
					panic(http.ErrAbortHandler)
				}
			}))
			upstream.EnableHTTP2 = tc.upstreamHTTP2
			upstream.StartTLS()
			t.Cleanup(upstream.Close)

			p, tunnelAddr, caPool := startTunnelProxy(t, nil)
			p.transport = &http.Transport{
				TLSClientConfig:   &tls.Config{InsecureSkipVerify: true},
				ForceAttemptHTTP2: tc.upstreamHTTP2,
				DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
					return (&net.Dialer{}).DialContext(ctx, network, upstream.Listener.Addr().String())
				},
			}
			records := auditTo(p)
			client := newTestClient(t, &http.Transport{
				Proxy:             http.ProxyURL(&url.URL{Scheme: "http", Host: tunnelAddr}),
				TLSClientConfig:   &tls.Config{RootCAs: caPool},
				ForceAttemptHTTP2: tc.clientHTTP2,
			})

			req, err := http.NewRequest(http.MethodGet, "https://upstream.example.com/cut", nil)
			require.NoError(t, err)
			resp, body, readErr, _ := fetch(t, client, req)
			require.Equal(t, tc.clientHTTP2, resp.ProtoMajor == 2)
			require.Equal(t, http.StatusOK, resp.StatusCode)
			require.Equal(t, "partial", body)
			require.ErrorContains(t, readErr, tc.wantClientErr)
			record := nextAudit(t, records)
			require.Equal(t, http.StatusOK, record.StatusCode)
			require.ErrorContains(t, record.Err, tc.wantAuditErr)

			// Only the stream is reset for an h2 client, not its connection.
			req, err = http.NewRequest(http.MethodGet, "https://upstream.example.com/complete", nil)
			require.NoError(t, err)
			_, body, readErr, reused := fetch(t, client, req)
			require.NoError(t, readErr)
			require.Equal(t, "partial", body)
			require.Equal(t, tc.clientHTTP2, reused)
		})
	}
}

func TestHTTPProxy_ClientLeavesMidResponse(t *testing.T) {
	upstreamAddr, _ := startScriptedUpstream(t,
		"HTTP/1.1 206 Partial Content\r\nTransfer-Encoding: chunked\r\n\r\n7\r\npartial\r\n", false)
	p, proxyAddr := startHTTPProxyWithMCP(t, nil, nil)
	records := auditTo(p)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	req := proxyRequest(t, http.MethodGet, proxyAddr, upstreamAddr, "/", "").WithContext(ctx)
	resp, err := newTestClient(t, &http.Transport{}).Do(req)
	require.NoError(t, err)
	defer resp.Body.Close()
	_, err = io.ReadFull(resp.Body, make([]byte, len("partial")))
	require.NoError(t, err)
	cancel()

	record := nextAudit(t, records)
	require.True(t, record.ClientCanceled)
	require.NoError(t, record.Err)
	require.Equal(t, http.StatusPartialContent, record.StatusCode)
}

func TestHTTPProxy_CompleteChunkedResponse(t *testing.T) {
	cases := []struct {
		name        string
		raw         string
		wantTrailer string
	}{
		{name: "without trailers", raw: "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n4\r\nbody\r\n0\r\n\r\n"},
		{name: "with trailers", raw: "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nTrailer: X-Test\r\n\r\n4\r\nbody\r\n0\r\nX-Test: value\r\n\r\n", wantTrailer: "value"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			upstreamAddr, _ := startScriptedUpstream(t, tc.raw, false)
			p, proxyAddr := startHTTPProxyWithMCP(t, nil, nil)
			records := auditTo(p)
			client := newTestClient(t, &http.Transport{})
			for _, wantReused := range []bool{false, true} {
				resp, body, readErr, reused := fetch(t, client, proxyRequest(t, http.MethodGet, proxyAddr, upstreamAddr, "/", ""))
				require.NoError(t, readErr)
				require.Equal(t, "body", body)
				require.Equal(t, tc.wantTrailer, resp.Trailer.Get("X-Test"))
				require.Equal(t, wantReused, reused)
				require.NoError(t, nextAudit(t, records).Err)
			}
		})
	}
}

// failingWriter is a ResponseWriter whose body writes fail with err, if set.
type failingWriter struct {
	*httptest.ResponseRecorder
	err error
}

func (w failingWriter) Write(b []byte) (int, error) {
	if w.err != nil {
		return 0, w.err
	}
	return w.ResponseRecorder.Write(b)
}

func TestWriteResponse_Error(t *testing.T) {
	errRead := errors.New("read failed")
	partial := func() io.Reader { return io.MultiReader(strings.NewReader("body"), iotest.ErrReader(errRead)) }

	cases := []struct {
		name          string
		status        int
		contentLength int64
		body          io.Reader
		writeErr      error
		want          error
	}{
		{name: "read error while flushing", status: http.StatusOK, contentLength: -1, body: partial(), want: errRead},
		{name: "read error with fixed length", status: http.StatusOK, contentLength: 100, body: partial(), want: errRead},
		{name: "write error", status: http.StatusOK, contentLength: 4, body: strings.NewReader("body"), writeErr: io.ErrClosedPipe},
		{name: "204 with a body", status: http.StatusNoContent, contentLength: -1, body: strings.NewReader("body"), writeErr: http.ErrBodyNotAllowed},
		{name: "clean EOF", status: http.StatusOK, contentLength: 4, body: strings.NewReader("body")},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p := &Proxy{logger: testLogger()}
			err := p.writeResponse(failingWriter{httptest.NewRecorder(), tc.writeErr}, &http.Response{
				StatusCode:    tc.status,
				ContentLength: tc.contentLength,
				Header:        http.Header{},
				Body:          transform.NewBufferedBody(io.NopCloser(tc.body), 0),
			})
			require.ErrorIs(t, err, tc.want)
		})
	}
}
