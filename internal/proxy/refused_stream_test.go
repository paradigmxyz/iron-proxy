package proxy

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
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
	cache, err := certcache.NewFromCA(caCert, caKey, 100, 72*time.Hour)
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
	cache, err := certcache.NewFromCA(caCert, caKey, 100, 72*time.Hour)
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
}
