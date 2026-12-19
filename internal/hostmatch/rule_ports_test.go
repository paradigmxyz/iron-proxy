package hostmatch

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"

	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v3"
)

func TestRulePorts_Matching(t *testing.T) {
	noPorts := []RuleConfig{{Host: "api.example.com"}}
	only443 := []RuleConfig{{Host: "api.example.com", Ports: []int{443}}}
	only80 := []RuleConfig{{Host: "api.example.com", Ports: []int{80}}}
	multiPort := []RuleConfig{{Host: "api.example.com", Ports: []int{443, 8443}}}
	ipv6Port := []RuleConfig{{CIDR: "2001:db8::/32", Ports: []int{443}}}

	makeCONNECT := func(target string) *http.Request {
		return &http.Request{
			Method: http.MethodConnect,
			Host:   target,
			URL:    &url.URL{Host: target},
		}
	}

	makePlainHTTPWithHTTPSURL := func(host string) *http.Request {
		return &http.Request{
			Method: http.MethodGet,
			Host:   host,
			URL:    &url.URL{Scheme: "https", Host: host, Path: "/v1"},
		}
	}

	cases := []struct {
		name  string
		rules []RuleConfig
		req   *http.Request
		want  bool
	}{
		{name: "no ports matches implicit 443", rules: noPorts, req: httptest.NewRequest(http.MethodGet, "https://api.example.com/v1", nil), want: true},
		{name: "no ports matches explicit 8443", rules: noPorts, req: httptest.NewRequest(http.MethodGet, "https://api.example.com:8443/v1", nil), want: true},
		{name: "no ports matches implicit 80", rules: noPorts, req: httptest.NewRequest(http.MethodGet, "http://api.example.com/v1", nil), want: true},
		{name: "ports [443] matches implicit https", rules: only443, req: httptest.NewRequest(http.MethodGet, "https://api.example.com/v1", nil), want: true},
		{name: "ports [443] matches explicit https 443", rules: only443, req: httptest.NewRequest(http.MethodGet, "https://api.example.com:443/v1", nil), want: true},
		{name: "ports [443] rejects explicit https 8443", rules: only443, req: httptest.NewRequest(http.MethodGet, "https://api.example.com:8443/v1", nil), want: false},
		{name: "ports [443] rejects implicit http 80", rules: only443, req: httptest.NewRequest(http.MethodGet, "http://api.example.com/v1", nil), want: false},
		{name: "ports [443] rejects plain http even with https URL scheme", rules: only443, req: makePlainHTTPWithHTTPSURL("api.example.com"), want: false},
		{name: "ports [443] matches CONNECT 443", rules: only443, req: makeCONNECT("api.example.com:443"), want: true},
		{name: "ports [443] rejects CONNECT 8443", rules: only443, req: makeCONNECT("api.example.com:8443"), want: false},
		{name: "ports [80] matches implicit http", rules: only80, req: httptest.NewRequest(http.MethodGet, "http://api.example.com/v1", nil), want: true},
		{name: "ports [80] matches explicit http 80", rules: only80, req: httptest.NewRequest(http.MethodGet, "http://api.example.com:80/v1", nil), want: true},
		{name: "ports [80] rejects implicit https", rules: only80, req: httptest.NewRequest(http.MethodGet, "https://api.example.com/v1", nil), want: false},
		{name: "ports [80] rejects explicit http 8080", rules: only80, req: httptest.NewRequest(http.MethodGet, "http://api.example.com:8080/v1", nil), want: false},
		{name: "multiple ports matches first", rules: multiPort, req: httptest.NewRequest(http.MethodGet, "https://api.example.com/v1", nil), want: true},
		{name: "multiple ports matches second", rules: multiPort, req: httptest.NewRequest(http.MethodGet, "https://api.example.com:8443/v1", nil), want: true},
		{name: "multiple ports rejects other", rules: multiPort, req: httptest.NewRequest(http.MethodGet, "https://api.example.com:6443/v1", nil), want: false},
		{name: "ipv6 implicit 443 matches", rules: ipv6Port, req: httptest.NewRequest(http.MethodGet, "https://[2001:db8::1]/v1", nil), want: true},
		{name: "ipv6 explicit 443 matches", rules: ipv6Port, req: httptest.NewRequest(http.MethodGet, "https://[2001:db8::1]:443/v1", nil), want: true},
		{name: "ipv6 explicit 8443 rejected", rules: ipv6Port, req: httptest.NewRequest(http.MethodGet, "https://[2001:db8::1]:8443/v1", nil), want: false},
		{name: "invalid non-numeric port rejected", rules: only443, req: makeCONNECT("api.example.com:abc"), want: false},
		{name: "empty port rejected", rules: only443, req: makeCONNECT("api.example.com:"), want: false},
		{name: "zero port rejected", rules: only443, req: makeCONNECT("api.example.com:0"), want: false},
		{name: "out of range port rejected", rules: only443, req: makeCONNECT("api.example.com:70000"), want: false},
		{name: "signed port rejected", rules: only443, req: makeCONNECT("api.example.com:+443"), want: false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rules, err := CompileRules(tc.rules, "test")
			require.NoError(t, err)
			require.Equal(t, tc.want, MatchAnyRule(rules, tc.req))
		})
	}
}

func TestRulePorts_Validation(t *testing.T) {
	cases := []struct {
		name    string
		ports   []int
		wantErr string
	}{
		{name: "port 1 valid", ports: []int{1}},
		{name: "port 65535 valid", ports: []int{65535}},
		{name: "port 0 rejected", ports: []int{0}, wantErr: "port 0 must be between 1 and 65535"},
		{name: "negative port rejected", ports: []int{-1}, wantErr: "port -1 must be between 1 and 65535"},
		{name: "port 65536 rejected", ports: []int{65536}, wantErr: "port 65536 must be between 1 and 65535"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := CompileRules([]RuleConfig{{Host: "api.example.com", Ports: tc.ports}}, "test")
			if tc.wantErr == "" {
				require.NoError(t, err)
				return
			}
			require.Error(t, err)
			require.Contains(t, err.Error(), tc.wantErr)
		})
	}
}

func TestRulePorts_DecodesFromYAMLKey(t *testing.T) {
	var rc RuleConfig
	require.NoError(t, yaml.Unmarshal([]byte("host: api.example.com\nports: [443, 8443]\n"), &rc))
	require.Equal(t, []int{443, 8443}, rc.Ports)

	rules, err := CompileRules([]RuleConfig{rc}, "test")
	require.NoError(t, err)
	require.True(t, rules[0].Ports[443])
	require.True(t, rules[0].Ports[8443])
	require.False(t, rules[0].Ports[80])
}
