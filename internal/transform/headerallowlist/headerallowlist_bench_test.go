package headerallowlist

import (
	"context"
	"net/http"
	"net/url"
	"testing"

	"github.com/ironsh/iron-proxy/internal/transform"
)

func BenchmarkHeaderAllowlist_TransformRequest(b *testing.B) {
	allowed := []string{
		"Accept", "Accept-Encoding", "Accept-Language", "Authorization",
		"Cache-Control", "Content-Length", "Content-Type", "Cookie",
		"If-Match", "If-Modified-Since", "If-None-Match", "Origin",
		"Referer", "User-Agent", "X-Api-Key", "X-Correlation-Id",
		"X-Forwarded-For", "X-Request-Id", "X-Trace-Id", "/^X-Custom-/",
	}
	ha, err := newFromConfig(config{Headers: allowed})
	if err != nil {
		b.Fatal(err)
	}
	tctx := &transform.TransformContext{}
	ctx := context.Background()
	req := &http.Request{
		Method: http.MethodPost,
		Host:   "api.example.com",
		URL:    &url.URL{Path: "/v1/items"},
		Header: http.Header{
			"Accept":          {"application/json"},
			"Accept-Encoding": {"gzip"},
			"Authorization":   {"Bearer tok"},
			"Content-Type":    {"application/json"},
			"User-Agent":      {"iron-client/1.0"},
			"X-Request-Id":    {"req-123"},
			"X-Trace-Id":      {"trace-456"},
			"X-Custom-Foo":    {"bar"},
		},
	}
	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		res, err := ha.TransformRequest(ctx, tctx, req)
		if err != nil || res.Action != transform.ActionContinue {
			b.Fatal("expected continue")
		}
	}
}
