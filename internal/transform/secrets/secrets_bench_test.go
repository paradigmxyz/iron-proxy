package secrets

import (
	"bytes"
	"encoding/base64"
	"io"
	"net/http"
	"net/url"
	"testing"

	"github.com/ironsh/iron-proxy/internal/transform"
)

func BenchmarkSwapHeaders_Literal(b *testing.B) {
	s := &Secrets{}
	sec := &resolvedSecret{
		proxyValue:   "IRON_SECRET_TOKEN",
		matchHeaders: []headerMatcher{{name: "Authorization"}},
	}
	b.ReportAllocs()
	for b.Loop() {
		req := &http.Request{
			Header: http.Header{
				"Authorization": {"Bearer IRON_SECRET_TOKEN"},
				"Content-Type":  {"application/json"},
			},
		}
		locs := s.swapHeaders(req, sec, "real-secret-value-12345")
		if len(locs) != 1 {
			b.Fatal("expected 1 swap")
		}
	}
}

func BenchmarkSwapHeaders_BasicAuth(b *testing.B) {
	s := &Secrets{}
	sec := &resolvedSecret{
		proxyValue:   "IRON_SECRET_TOKEN",
		matchHeaders: []headerMatcher{{name: "Authorization"}},
	}
	basic := "Basic " + base64.StdEncoding.EncodeToString([]byte("user:IRON_SECRET_TOKEN"))
	b.ReportAllocs()
	for b.Loop() {
		req := &http.Request{
			Header: http.Header{
				"Authorization": {basic},
			},
		}
		locs := s.swapHeaders(req, sec, "real-secret-value-12345")
		if len(locs) != 1 {
			b.Fatal("expected 1 swap")
		}
	}
}

func BenchmarkSwapBody_Miss64KB(b *testing.B) {
	s := &Secrets{}
	sec := &resolvedSecret{
		proxyValue:      "IRON_SECRET_TOKEN",
		proxyValueBytes: []byte("IRON_SECRET_TOKEN"),
		matchBody:       true,
	}
	payload := bytes.Repeat([]byte("hello world payload line "), 2560)
	bb := transform.NewBufferedBodyFromBytes(payload)
	req := &http.Request{
		URL:  &url.URL{Path: "/v1/messages"},
		Body: bb,
	}
	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		if loc := s.swapBody(req, sec, "real-secret"); loc != "" {
			b.Fatal("unexpected match")
		}
	}
}

func BenchmarkSwapBody_Hit64KB(b *testing.B) {
	s := &Secrets{}
	sec := &resolvedSecret{
		proxyValue:      "IRON_SECRET_TOKEN",
		proxyValueBytes: []byte("IRON_SECRET_TOKEN"),
		matchBody:       true,
	}
	payload := append(bytes.Repeat([]byte("a"), 64*1024), []byte("IRON_SECRET_TOKEN")...)
	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		bb := transform.NewBufferedBody(io.NopCloser(bytes.NewReader(payload)), 0)
		req := &http.Request{
			URL:  &url.URL{Path: "/v1/messages"},
			Body: bb,
		}
		if loc := s.swapBody(req, sec, "real-secret"); loc != "body" {
			b.Fatal("expected match")
		}
	}
}
