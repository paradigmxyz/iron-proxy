package hostmatch

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestMatchPathNormalization(t *testing.T) {
	cases := []struct {
		name    string
		pattern string
		reqPath string
		want    bool
	}{
		{name: "exact match", pattern: "/mcp", reqPath: "/mcp", want: true},
		{name: "trailing slash on request", pattern: "/mcp", reqPath: "/mcp/", want: true},
		{name: "trailing slash on pattern", pattern: "/mcp/", reqPath: "/mcp", want: true},
		{name: "duplicate leading slash", pattern: "/mcp", reqPath: "//mcp", want: true},
		{name: "multiple consecutive slashes", pattern: "/v1/mcp", reqPath: "///v1///mcp//", want: true},
		{name: "path parameter on segment", pattern: "/mcp", reqPath: "/mcp;x=1", want: true},
		{name: "path parameters on multiple segments", pattern: "/v1/mcp", reqPath: "/v1;a=1/mcp;b=2", want: true},
		{name: "path parameter with trailing slash", pattern: "/mcp", reqPath: "/mcp;x=1/", want: true},
		{name: "root path preserved", pattern: "/", reqPath: "/", want: true},
		{name: "root with duplicate slashes", pattern: "/", reqPath: "//", want: true},
		{name: "root with path parameter", pattern: "/", reqPath: "/;x=1", want: true},
		{name: "wildcard prefix with params and slashes", pattern: "/v1/*", reqPath: "//v1;a=1/models/", want: true},
		{name: "wildcard prefix base with trailing slash", pattern: "/v1/*", reqPath: "/v1/", want: true},
		{name: "dot segment traversal normalized", pattern: "/v1/*", reqPath: "/v1/../secret", want: false},
		{name: "non-matching path", pattern: "/mcp", reqPath: "/other", want: false},
		{name: "empty request path", pattern: "/mcp", reqPath: "", want: false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			require.Equal(t, tc.want, MatchPath(tc.pattern, tc.reqPath))
		})
	}
}
