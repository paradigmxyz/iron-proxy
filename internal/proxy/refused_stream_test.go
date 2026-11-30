package proxy

import (
	"bufio"
	"bytes"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"golang.org/x/net/http2"
	"golang.org/x/net/http2/hpack"

	"github.com/ironsh/iron-proxy/internal/certcache"
	"github.com/ironsh/iron-proxy/internal/transform"
)

// serveRefuseFirstStream speaks prior-knowledge h2c on one connection. It
// answers the first stream with RST_STREAM(REFUSED_STREAM) after reading its
// body, and every later stream with 200 echoing the body it received.
func serveRefuseFirstStream(ln net.Listener, bodies chan<- string) {
	conn, err := ln.Accept()
	if err != nil {
		return
	}
	defer conn.Close()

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

	finish := func(id uint32) error {
		body := streamBodies[id].String()
		delete(streamBodies, id)
		if !refused {
			refused = true
			return fr.WriteRSTStream(id, http2.ErrCodeRefusedStream)
		}
		bodies <- body
		hbuf.Reset()
		_ = enc.WriteField(hpack.HeaderField{Name: ":status", Value: "200"})
		if err := fr.WriteHeaders(http2.HeadersFrameParam{StreamID: id, BlockFragment: hbuf.Bytes(), EndHeaders: true}); err != nil {
			return err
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
				if err := finish(f.StreamID); err != nil {
					return
				}
			}
		case *http2.DataFrame:
			if buf, ok := streamBodies[f.StreamID]; ok {
				buf.Write(f.Data())
				if f.StreamEnded() {
					if err := finish(f.StreamID); err != nil {
						return
					}
				}
			}
		case *http2.PingFrame:
			if !f.IsAck() {
				_ = fr.WritePing(true, f.Data)
			}
		}
	}
}

func TestHTTPProxy_RetriesRefusedStreamWithBody(t *testing.T) {
	upstreamLn, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = upstreamLn.Close() })
	bodies := make(chan string, 1)
	go serveRefuseFirstStream(upstreamLn, bodies)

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
	protocols := new(http.Protocols)
	protocols.SetUnencryptedHTTP2(true)
	p.transport = &http.Transport{Protocols: protocols}

	httpLn, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	go func() { _ = p.httpServer.Serve(httpLn) }()
	t.Cleanup(func() { _ = p.httpServer.Close() })

	req, err := http.NewRequest(http.MethodPost, fmt.Sprintf("http://%s/graphql", httpLn.Addr()), strings.NewReader(`{"query":"x"}`))
	require.NoError(t, err)
	req.Host = upstreamLn.Addr().String()

	resp, err := http.DefaultClient.Do(req)
	require.NoError(t, err)
	defer resp.Body.Close()
	require.Equal(t, http.StatusOK, resp.StatusCode)
	require.Equal(t, `{"query":"x"}`, <-bodies)
}
