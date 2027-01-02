package allowlist

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"testing"

	"github.com/ironsh/iron-proxy/internal/transform"
)

func BenchmarkAllowlist_TransformRequest(b *testing.B) {
	domains := make([]string, 50)
	for i := range domains {
		domains[i] = fmt.Sprintf("api-%02d.service.example.com", i)
	}
	al, err := New(domains, []string{"10.0.0.0/8", "192.168.0.0/16"})
	if err != nil {
		b.Fatal(err)
	}
	req := &http.Request{
		Method: http.MethodGet,
		Host:   "api-49.service.example.com:443",
		URL:    &url.URL{Path: "/v1/messages"},
	}
	tctx := &transform.TransformContext{}
	ctx := context.Background()
	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		res, err := al.TransformRequest(ctx, tctx, req)
		if err != nil || res.Action != transform.ActionContinue {
			b.Fatal("expected continue")
		}
	}
}
