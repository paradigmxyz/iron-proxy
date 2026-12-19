package hostmatch

import (
	"crypto/tls"
	"net/http"
	"net/url"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestCompileRules_WildcardMethodMatchesAll(t *testing.T) {
	rules, err := CompileRules([]RuleConfig{
		{Host: "example.com", Methods: []string{"*"}},
	}, "test")
	require.NoError(t, err)
	require.Len(t, rules, 1)
	require.Nil(t, rules[0].Methods, "wildcard method should result in nil Methods (match all)")

	for _, method := range []string{"GET", "POST", "PUT", "DELETE", "PATCH", "OPTIONS", "HEAD"} {
		require.True(t, rules[0].matches("example.com", method, "/"), "method %s should match", method)
	}
}

func TestCompileRules_ExplicitMethodsFiltered(t *testing.T) {
	rules, err := CompileRules([]RuleConfig{
		{Host: "example.com", Methods: []string{"GET", "post"}},
	}, "test")
	require.NoError(t, err)
	require.Len(t, rules, 1)
	require.NotNil(t, rules[0].Methods)

	require.True(t, rules[0].matches("example.com", "GET", "/"))
	require.True(t, rules[0].matches("example.com", "POST", "/"))
	require.False(t, rules[0].matches("example.com", "DELETE", "/"))
}

func TestCompileRules_NoMethodsMatchesAll(t *testing.T) {
	rules, err := CompileRules([]RuleConfig{
		{Host: "example.com"},
	}, "test")
	require.NoError(t, err)
	require.Len(t, rules, 1)
	require.Nil(t, rules[0].Methods)

	require.True(t, rules[0].matches("example.com", "GET", "/"))
	require.True(t, rules[0].matches("example.com", "DELETE", "/"))
}

func TestCompileRules_Ports(t *testing.T) {
	rules, err := CompileRules([]RuleConfig{
		{Host: "api.example.com", Ports: []int{443, 8443}},
	}, "test")
	require.NoError(t, err)
	require.Len(t, rules, 1)

	cases := []struct {
		name string
		host string
		tls  bool
		want bool
	}{
		{name: "implicit https 443 matches", host: "api.example.com", tls: true, want: true},
		{name: "explicit 443 matches", host: "api.example.com:443", tls: true, want: true},
		{name: "explicit 8443 matches", host: "api.example.com:8443", tls: true, want: true},
		{name: "implicit http 80 rejected", host: "api.example.com", tls: false, want: false},
		{name: "explicit 8500 rejected", host: "api.example.com:8500", tls: false, want: false},
		{name: "explicit 8500 inside tls rejected", host: "api.example.com:8500", tls: true, want: false},
		{name: "invalid port rejected", host: "api.example.com:bad", tls: true, want: false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req := &http.Request{
				Method: http.MethodGet,
				Host:   tc.host,
				URL:    &url.URL{Path: "/"},
			}
			if tc.tls {
				req.TLS = &tls.ConnectionState{}
			}
			require.Equal(t, tc.want, rules[0].MatchesRequest(req))
		})
	}
}

func TestCompileRules_InvalidPortRejected(t *testing.T) {
	cases := []struct {
		name string
		port int
	}{
		{name: "zero", port: 0},
		{name: "negative", port: -1},
		{name: "above 65535", port: 65536},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := CompileRules([]RuleConfig{
				{Host: "api.example.com", Ports: []int{tc.port}},
			}, "allowlist")
			require.Error(t, err)
			require.Contains(t, err.Error(), "must be between 1 and 65535")
		})
	}
}
