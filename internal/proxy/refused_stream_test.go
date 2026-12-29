package proxy

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"golang.org/x/net/http2"
	"golang.org/x/net/http2/hpack"

	"github.com/ironsh/iron-proxy/internal/certcache"
	"github.com/ironsh/iron-proxy/internal/transform"
)

type h2ObservedStream struct {
	body               string
	headersEndedStream bool
}

// serveRefuseFirstStream speaks prior-knowledge h2c on one connection. It
// answers the first stream with RST_STREAM(REFUSED_STREAM) after reading its
// body, and every later stream with 200 echoing the body it received.
func serveRefuseFirstStream(ln net.Listener, observed chan<- h2ObservedStream) {
	conn, err := ln.Accept()
	if err != nil {
		return
	}
	defer func() { _ = conn.Close() }() // best-effort cleanup in test server

	br := bufio.NewReader(conn)
	preface := make([]byte, len(http2.ClientPreface))
	if _, err := io.ReadFull(br, preface); err != nil {
		return
	}
	fr := http2.NewFramer(conn, br)
	if err := fr.WriteSettings(); err != nil {
		return
	}

	var hbuf bytes.Buffer
	enc := hpack.NewEncoder(&hbuf)
	streamBodies := map[uint32]*bytes.Buffer{}
	refused := false

	finish := func(id uint32, headersEnded bool) error {
		body := streamBodies[id].String()
		delete(streamBodies, id)
		if !refused {
			refused = true
			return fr.WriteRSTStream(id, http2.ErrCodeRefusedStream)
		}
		observed <- h2ObservedStream{body: body, headersEndedStream: headersEnded}
		hbuf.Reset()
		_ = enc.WriteField(hpack.HeaderField{Name: ":status", Value: "200"}) // bytes.Buffer.Write never fails
		if err := fr.WriteHeaders(http2.HeadersFrameParam{
			StreamID:      id,
			BlockFragment: hbuf.Bytes(),
			EndHeaders:    true,
			EndStream:     len(body) == 0,
		}); err != nil {
			return err
		}
		if len(body) == 0 {
			return nil
		}
		return fr.WriteData(id, true, []byte(body))
	}

	for {
		f, err := fr.ReadFrame()
		if err != nil {
			return
		}
		switch f := f.(type) {
		case *http2.SettingsFrame:
			if !f.IsAck() {
				if err := fr.WriteSettingsAck(); err != nil {
					return
				}
			}
		case *http2.HeadersFrame:
			streamBodies[f.StreamID] = &bytes.Buffer{}
			if f.StreamEnded() {
				if err := finish(f.StreamID, true); err != nil {
					return
				}
			}
		case *http2.DataFrame:
			if buf, ok := streamBodies[f.StreamID]; ok {
				buf.Write(f.Data())
				if f.StreamEnded() {
					if err := finish(f.StreamID, false); err != nil {
						return
					}
				}
			}
		case *http2.PingFrame:
			if !f.IsAck() {
				_ = fr.WritePing(true, f.Data) // best-effort pong in test server
			}
		}
	}
}

func TestHTTPProxy_RetriesRefusedStreamWithBody(t *testing.T) {
	const maxBody = 32

	caCert, caKey := generateTestCA(t)
	cache, err := certcache.NewFromCA(caCert, caKey, 100, 72*time.Hour, certcache.KeyAlgorithmECDSAP256)
	require.NoError(t, err)

	cases := []struct {
		name           string
		method         string
		body           string
		unknownLength  bool
		wantStatus     int
		wantHeadersEnd bool
	}{
		{
			name:       "POST within limit retries",
			method:     http.MethodPost,
			body:       `{"query":"x"}`,
			wantStatus: http.StatusOK,
		},
		{
			name:           "POST empty body retries as bodyless",
			method:         http.MethodPost,
			body:           "",
			wantStatus:     http.StatusOK,
			wantHeadersEnd: true,
		},
		{
			name:           "GET nil body retries as bodyless",
			method:         http.MethodGet,
			body:           "",
			wantStatus:     http.StatusOK,
			wantHeadersEnd: true,
		},
		{
			name:       "POST over limit does not buffer and returns 502",
			method:     http.MethodPost,
			body:       strings.Repeat("a", maxBody+1),
			wantStatus: http.StatusBadGateway,
		},
		{
			name:          "POST unknown length does not buffer and returns 502",
			method:        http.MethodPost,
			body:          `{"query":"x"}`,
			unknownLength: true,
			wantStatus:    http.StatusBadGateway,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			upstreamLn, err := net.Listen("tcp", "127.0.0.1:0")
			require.NoError(t, err)
			t.Cleanup(func() { _ = upstreamLn.Close() }) // best-effort cleanup
			observed := make(chan h2ObservedStream, 1)
			go serveRefuseFirstStream(upstreamLn, observed)

			pipeline := transform.NewPipeline(nil, transform.BodyLimits{MaxRequestBodyBytes: maxBody}, testLogger())
			p := New(Options{
				HTTPAddr:  "127.0.0.1:0",
				CertCache: cache,
				Pipeline:  transform.NewPipelineHolder(pipeline),
				Logger:    testLogger(),
			})
			protocols := new(http.Protocols)
			protocols.SetUnencryptedHTTP2(true)
			tr := &http.Transport{Protocols: protocols}
			p.transport = tr
			t.Cleanup(tr.CloseIdleConnections)

			httpLn, err := net.Listen("tcp", "127.0.0.1:0")
			require.NoError(t, err)
			go func() { _ = p.httpServer.Serve(httpLn) }() // returns ErrServerClosed on cleanup
			t.Cleanup(func() { _ = p.httpServer.Close() }) // best-effort cleanup

			var reqBody io.Reader
			if tc.body != "" {
				if tc.unknownLength {
					// io.Reader wrapper hides concrete type so net/http uses chunked encoding.
					reqBody = struct{ io.Reader }{strings.NewReader(tc.body)}
				} else {
					reqBody = strings.NewReader(tc.body)
				}
			}
			req, err := http.NewRequest(tc.method, fmt.Sprintf("http://%s/graphql", httpLn.Addr()), reqBody)
			require.NoError(t, err)
			req.Host = upstreamLn.Addr().String()

			resp, err := http.DefaultClient.Do(req)
			require.NoError(t, err)
			defer func() { _ = resp.Body.Close() }() // best-effort cleanup
			respBody, err := io.ReadAll(resp.Body)
			require.NoError(t, err)
			require.Equal(t, tc.wantStatus, resp.StatusCode)

			if tc.wantStatus == http.StatusOK {
				got := <-observed
				require.Equal(t, tc.body, got.body)
				require.Equal(t, tc.body, string(respBody))
				require.Equal(t, tc.wantHeadersEnd, got.headersEndedStream)
			}
			require.Equal(t, int64(0), p.replayBufferBudget.inUse.Load())
		})
	}
}

type cancelOnReadBody struct {
	cancel context.CancelFunc
}

func (c *cancelOnReadBody) Read(_ []byte) (int, error) {
	c.cancel()
	return 0, context.Canceled
}

func (c *cancelOnReadBody) Close() error { return nil }

func TestHTTPProxy_PrepareReplayBodyClientCancel(t *testing.T) {
	caCert, caKey := generateTestCA(t)
	cache, err := certcache.NewFromCA(caCert, caKey, 100, 72*time.Hour, certcache.KeyAlgorithmECDSAP256)
	require.NoError(t, err)

	pipeline := transform.NewPipeline(nil, transform.BodyLimits{MaxRequestBodyBytes: 1 << 20}, testLogger())
	p := New(Options{
		HTTPAddr:  "127.0.0.1:0",
		CertCache: cache,
		Pipeline:  transform.NewPipelineHolder(pipeline),
		Logger:    testLogger(),
	})

	p.transport = &http.Transport{
		DialContext: func(context.Context, string, string) (net.Conn, error) {
			return nil, errors.New("upstream should not be dialed")
		},
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	req := httptest.NewRequest(http.MethodPost, "http://example.com/test", &cancelOnReadBody{cancel: cancel}).WithContext(ctx)
	req.ContentLength = 10
	rec := httptest.NewRecorder()

	p.handleDirectHTTP(rec, req)

	// markIfClientCancel returns without writing a 502 error response.
	require.Equal(t, http.StatusOK, rec.Code)
	require.Empty(t, rec.Body.String())
	require.Equal(t, int64(0), p.replayBufferBudget.inUse.Load())
}

func TestReplayBufferBudget(t *testing.T) {
	cases := []struct {
		name string
		run  func(t *testing.T)
	}{
		{
			name: "zero and negative reservations succeed without changing usage",
			run: func(t *testing.T) {
				b := replayBufferBudget{limit: 16}
				require.True(t, b.reserve(0))
				require.True(t, b.reserve(-5))
				require.Equal(t, int64(0), b.inUse.Load())
				b.release(0)
				b.release(-5)
				require.Equal(t, int64(0), b.inUse.Load())
			},
		},
		{
			name: "zero limit rejects positive reservations",
			run: func(t *testing.T) {
				b := replayBufferBudget{limit: 0}
				require.False(t, b.reserve(1))
				require.True(t, b.reserve(0))
				require.Equal(t, int64(0), b.inUse.Load())
			},
		},
		{
			name: "enforces aggregate limit and restores capacity on release",
			run: func(t *testing.T) {
				b := replayBufferBudget{limit: 16}
				require.True(t, b.reserve(10))
				require.Equal(t, int64(10), b.inUse.Load())
				require.False(t, b.reserve(7))
				require.True(t, b.reserve(6))
				require.Equal(t, int64(16), b.inUse.Load())
				require.False(t, b.reserve(1))
				b.release(10)
				require.Equal(t, int64(6), b.inUse.Load())
				require.True(t, b.reserve(10))
				b.release(16)
				require.Equal(t, int64(0), b.inUse.Load())
			},
		},
		{
			name: "rejects overflow without wrapping",
			run: func(t *testing.T) {
				b := replayBufferBudget{limit: math.MaxInt64}
				require.True(t, b.reserve(10))
				require.False(t, b.reserve(math.MaxInt64-5))
				b.release(10)
				require.Equal(t, int64(0), b.inUse.Load())
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, tc.run)
	}
}

type blockingReadBody struct {
	started chan struct{}
	release chan struct{}
	once    sync.Once
	data    *strings.Reader
	err     error
}

func (b *blockingReadBody) Read(p []byte) (int, error) {
	b.once.Do(func() { close(b.started) })
	<-b.release
	if b.err != nil {
		return 0, b.err
	}
	return b.data.Read(p)
}

func (b *blockingReadBody) Close() error { return nil }

func TestHTTPProxy_ReplayBufferBudgetExhaustionAndRelease(t *testing.T) {
	caCert, caKey := generateTestCA(t)
	cache, err := certcache.NewFromCA(caCert, caKey, 100, 72*time.Hour, certcache.KeyAlgorithmECDSAP256)
	require.NoError(t, err)

	// Upstream echoing request bodies over HTTP/1.1 for streaming fallback verification.
	echoUpstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(body) // best-effort write in test server
	}))
	t.Cleanup(echoUpstream.Close)

	pipeline := transform.NewPipeline(nil, transform.BodyLimits{MaxRequestBodyBytes: 64}, testLogger())
	p := New(Options{
		HTTPAddr:  "127.0.0.1:0",
		CertCache: cache,
		Pipeline:  transform.NewPipelineHolder(pipeline),
		Logger:    testLogger(),
	})
	p.replayBufferBudget.limit = 16
	tr := &http.Transport{}
	p.transport = tr
	t.Cleanup(tr.CloseIdleConnections)

	// Request 1 reserves the entire 16-byte budget and stalls mid-read.
	stalledBody := &blockingReadBody{
		started: make(chan struct{}),
		release: make(chan struct{}),
		data:    strings.NewReader(strings.Repeat("x", 16)),
	}
	req1 := httptest.NewRequest(http.MethodPost, echoUpstream.URL+"/stalled", stalledBody)
	req1.ContentLength = 16
	rec1 := httptest.NewRecorder()
	done1 := make(chan struct{})
	go func() {
		defer close(done1)
		p.handleDirectHTTP(rec1, req1)
	}()

	<-stalledBody.started
	require.Equal(t, int64(16), p.replayBufferBudget.inUse.Load())

	// While budget is exhausted, request 2 falls back to streaming and still succeeds.
	payload2 := "streamed!!"
	req2 := httptest.NewRequest(http.MethodPost, echoUpstream.URL+"/stream", strings.NewReader(payload2))
	req2.ContentLength = int64(len(payload2))
	rec2 := httptest.NewRecorder()
	p.handleDirectHTTP(rec2, req2)
	require.Equal(t, http.StatusOK, rec2.Code)
	require.Equal(t, payload2, rec2.Body.String())
	require.Equal(t, int64(16), p.replayBufferBudget.inUse.Load())

	// Unblock request 1 and verify budget is released upon completion.
	close(stalledBody.release)
	<-done1
	require.Equal(t, http.StatusOK, rec1.Code)
	require.Equal(t, strings.Repeat("x", 16), rec1.Body.String())
	require.Equal(t, int64(0), p.replayBufferBudget.inUse.Load())

	// Verify budget is also released on body read error and upstream dial error.
	cases := []struct {
		name       string
		body       io.ReadCloser
		url        string
		dialErr    error
		wantStatus int
	}{
		{
			name:       "body read error releases budget",
			body:       &blockingReadBody{started: make(chan struct{}), release: closedChan(), err: errors.New("boom")},
			url:        echoUpstream.URL + "/err",
			wantStatus: http.StatusBadGateway,
		},
		{
			name:       "upstream dial error releases budget",
			body:       io.NopCloser(strings.NewReader("12345678")),
			url:        "http://example.invalid/fail",
			dialErr:    errors.New("dial failed"),
			wantStatus: http.StatusBadGateway,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			testProxy := New(Options{
				HTTPAddr:  "127.0.0.1:0",
				CertCache: cache,
				Pipeline:  transform.NewPipelineHolder(pipeline),
				Logger:    testLogger(),
			})
			testProxy.replayBufferBudget.limit = 16
			if tc.dialErr != nil {
				testProxy.transport = &http.Transport{
					DialContext: func(context.Context, string, string) (net.Conn, error) {
						return nil, tc.dialErr
					},
				}
			} else {
				testProxy.transport = &http.Transport{}
			}
			t.Cleanup(testProxy.transport.CloseIdleConnections)

			req := httptest.NewRequest(http.MethodPost, tc.url, tc.body)
			req.ContentLength = 8
			rec := httptest.NewRecorder()
			testProxy.handleDirectHTTP(rec, req)

			require.Equal(t, tc.wantStatus, rec.Code)
			require.Equal(t, int64(0), testProxy.replayBufferBudget.inUse.Load())
		})
	}
}

func closedChan() chan struct{} {
	ch := make(chan struct{})
	close(ch)
	return ch
}

func TestHTTPProxy_ReplayBufferBudgetSkipsH2RetryWhenExhausted(t *testing.T) {
	caCert, caKey := generateTestCA(t)
	cache, err := certcache.NewFromCA(caCert, caKey, 100, 72*time.Hour, certcache.KeyAlgorithmECDSAP256)
	require.NoError(t, err)

	pipeline := transform.NewPipeline(nil, transform.BodyLimits{MaxRequestBodyBytes: 64}, testLogger())
	p := New(Options{
		HTTPAddr:  "127.0.0.1:0",
		CertCache: cache,
		Pipeline:  transform.NewPipelineHolder(pipeline),
		Logger:    testLogger(),
	})
	p.replayBufferBudget.limit = 16

	protocols := new(http.Protocols)
	protocols.SetUnencryptedHTTP2(true)
	tr := &http.Transport{Protocols: protocols}
	p.transport = tr
	t.Cleanup(tr.CloseIdleConnections)

	// Exhaust the budget so non-empty requests fall back to streaming (no GetBody).
	require.True(t, p.replayBufferBudget.reserve(16))
	defer p.replayBufferBudget.release(16)

	// Non-empty POST cannot be buffered while budget is exhausted, so REFUSED_STREAM returns 502.
	ln1, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = ln1.Close() }) // best-effort cleanup
	go serveRefuseFirstStream(ln1, make(chan h2ObservedStream, 1))

	req1 := httptest.NewRequest(http.MethodPost, fmt.Sprintf("http://%s/exhausted", ln1.Addr()), strings.NewReader("payload"))
	req1.ContentLength = 7
	rec1 := httptest.NewRecorder()
	p.handleDirectHTTP(rec1, req1)
	require.Equal(t, http.StatusBadGateway, rec1.Code)

	// Empty POST consumes 0 bytes and remains H2-retryable even when budget is exhausted.
	ln2, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = ln2.Close() }) // best-effort cleanup
	observed2 := make(chan h2ObservedStream, 1)
	go serveRefuseFirstStream(ln2, observed2)

	req2 := httptest.NewRequest(http.MethodPost, fmt.Sprintf("http://%s/empty", ln2.Addr()), http.NoBody)
	req2.ContentLength = 0
	rec2 := httptest.NewRecorder()
	p.handleDirectHTTP(rec2, req2)
	require.Equal(t, http.StatusOK, rec2.Code)
	got2 := <-observed2
	require.Empty(t, got2.body)
	require.True(t, got2.headersEndedStream)

	// Once budget is released, non-empty POST buffers and retries REFUSED_STREAM.
	p.replayBufferBudget.release(16)
	ln3, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = ln3.Close() }) // best-effort cleanup
	observed3 := make(chan h2ObservedStream, 1)
	go serveRefuseFirstStream(ln3, observed3)

	req3 := httptest.NewRequest(http.MethodPost, fmt.Sprintf("http://%s/recovered", ln3.Addr()), strings.NewReader("payload"))
	req3.ContentLength = 7
	rec3 := httptest.NewRecorder()
	p.handleDirectHTTP(rec3, req3)
	require.Equal(t, http.StatusOK, rec3.Code)
	require.Equal(t, "payload", rec3.Body.String())
	got3 := <-observed3
	require.Equal(t, "payload", got3.body)
	require.Equal(t, int64(0), p.replayBufferBudget.inUse.Load())

	// Re-reserve so the defer release stays balanced.
	require.True(t, p.replayBufferBudget.reserve(16))
}
