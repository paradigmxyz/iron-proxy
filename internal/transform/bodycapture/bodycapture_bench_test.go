package bodycapture

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"net/url"
	"testing"

	"github.com/ironsh/iron-proxy/internal/hostmatch"
	"github.com/ironsh/iron-proxy/internal/transform"
)

func BenchmarkBodyCapture_LargeBody256KB_PreBuffered(b *testing.B) {
	compiled, err := hostmatch.CompileRules([]hostmatch.RuleConfig{
		{Host: "api.anthropic.com", Methods: []string{"POST"}, Paths: []string{"/v1/messages"}},
	}, "body_capture")
	if err != nil {
		b.Fatal(err)
	}
	bc := &bodyCapture{rules: compiled, maxRequestBodyBytes: defaultMaxRequestBodyBytes}
	payload := bytes.Repeat([]byte("hello world prompt payload "), 10000) // ~270 KB
	u := &url.URL{Scheme: "https", Host: "api.anthropic.com", Path: "/v1/messages"}

	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		bb := transform.NewBufferedBodyFromBytes(payload)
		req := &http.Request{Method: "POST", Host: "api.anthropic.com", URL: u, Body: bb}
		tctx := &transform.TransformContext{}
		if _, err := bc.TransformRequest(context.Background(), tctx, req); err != nil {
			b.Fatal(err)
		}
		if tctx.BodyCapture == nil || !tctx.BodyCapture.RequestBodyTruncated() {
			b.Fatal("expected truncated capture")
		}
	}
}

func BenchmarkBodyCapture_LargeBody256KB_Streaming(b *testing.B) {
	compiled, err := hostmatch.CompileRules([]hostmatch.RuleConfig{
		{Host: "api.anthropic.com", Methods: []string{"POST"}, Paths: []string{"/v1/messages"}},
	}, "body_capture")
	if err != nil {
		b.Fatal(err)
	}
	bc := &bodyCapture{rules: compiled, maxRequestBodyBytes: defaultMaxRequestBodyBytes}
	payload := bytes.Repeat([]byte("hello world prompt payload "), 10000) // ~270 KB
	u := &url.URL{Scheme: "https", Host: "api.anthropic.com", Path: "/v1/messages"}

	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		bb := transform.NewBufferedBody(io.NopCloser(bytes.NewReader(payload)), 1024*1024)
		req := &http.Request{Method: "POST", Host: "api.anthropic.com", URL: u, Body: bb}
		tctx := &transform.TransformContext{}
		if _, err := bc.TransformRequest(context.Background(), tctx, req); err != nil {
			b.Fatal(err)
		}
		if tctx.BodyCapture == nil || !tctx.BodyCapture.RequestBodyTruncated() {
			b.Fatal("expected truncated capture")
		}
	}
}

func BenchmarkBodyCapture_SmallBody4KB_PreBuffered(b *testing.B) {
	compiled, err := hostmatch.CompileRules([]hostmatch.RuleConfig{
		{Host: "api.anthropic.com", Methods: []string{"POST"}, Paths: []string{"/v1/messages"}},
	}, "body_capture")
	if err != nil {
		b.Fatal(err)
	}
	bc := &bodyCapture{rules: compiled, maxRequestBodyBytes: defaultMaxRequestBodyBytes}
	payload := bytes.Repeat([]byte("hello world "), 340) // ~4 KB
	u := &url.URL{Scheme: "https", Host: "api.anthropic.com", Path: "/v1/messages"}

	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		bb := transform.NewBufferedBodyFromBytes(payload)
		req := &http.Request{Method: "POST", Host: "api.anthropic.com", URL: u, Body: bb}
		tctx := &transform.TransformContext{}
		if _, err := bc.TransformRequest(context.Background(), tctx, req); err != nil {
			b.Fatal(err)
		}
		if tctx.BodyCapture == nil || tctx.BodyCapture.RequestBodyTruncated() {
			b.Fatal("expected untruncated capture")
		}
	}
}
