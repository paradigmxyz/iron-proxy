package proxy

import (
	"net/http"
	"testing"
)

func BenchmarkSanitizeUpstreamHeaders(b *testing.B) {
	b.ReportAllocs()
	for b.Loop() {
		h := http.Header{
			"Accept":              {"application/json"},
			"Authorization":       {"Bearer tok"},
			"Connection":          {"keep-alive, X-Custom-Hop"},
			"Keep-Alive":          {"timeout=5"},
			"Proxy-Authorization": {"Basic abc"},
			"Te":                  {"trailers"},
			"User-Agent":          {"iron-client/1.0"},
			"X-Custom-Hop":        {"drop-me"},
		}
		sanitizeUpstreamHeaders(h)
	}
}

func BenchmarkHeaderHasToken(b *testing.B) {
	h := http.Header{
		"Connection": {"keep-alive, upgrade"},
	}
	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		if !headerHasToken(h, "Connection", "upgrade") {
			b.Fatal("expected upgrade token")
		}
	}
}
