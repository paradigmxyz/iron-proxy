package hostmatch

import (
	"fmt"
	"testing"
)

func BenchmarkMatcher_Matches_ExactHit(b *testing.B) {
	domains := make([]string, 50)
	for i := range domains {
		domains[i] = fmt.Sprintf("api-%02d.service.example.com", i)
	}
	m, err := New(domains, nil)
	if err != nil {
		b.Fatal(err)
	}
	host := "api-49.service.example.com"
	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		if !m.Matches(host) {
			b.Fatal("expected match")
		}
	}
}

func BenchmarkMatcher_Matches_Miss(b *testing.B) {
	domains := make([]string, 50)
	for i := range domains {
		domains[i] = fmt.Sprintf("api-%02d.service.example.com", i)
	}
	m, err := New(domains, []string{"10.0.0.0/8", "192.168.0.0/16"})
	if err != nil {
		b.Fatal(err)
	}
	host := "unlisted.other.example.org"
	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		if m.Matches(host) {
			b.Fatal("expected miss")
		}
	}
}

func BenchmarkMatcher_Matches_CIDR(b *testing.B) {
	m, err := New([]string{"api.example.com"}, []string{"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"})
	if err != nil {
		b.Fatal(err)
	}
	host := "192.168.1.42"
	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		if !m.Matches(host) {
			b.Fatal("expected match")
		}
	}
}
