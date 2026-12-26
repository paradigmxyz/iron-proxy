package proxy

import (
	"bytes"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v3"

	"github.com/ironsh/iron-proxy/internal/hostmatch"
	"github.com/ironsh/iron-proxy/internal/mcp"
	"github.com/ironsh/iron-proxy/internal/transform"
	"github.com/ironsh/iron-proxy/internal/transform/allowlist"
	_ "github.com/ironsh/iron-proxy/internal/transform/secrets"
)

func TestMCPDenialDoesNotLeakSwappedBodySecret(t *testing.T) {
	const (
		secretEnvVar = "IRON_TEST_MCP_SECRET_CONFINEMENT"
		proxyToken   = "proxy-tok-mcp-12345"
		realSecret   = "ghp_REAL_SUPER_SECRET_VALUE_DO_NOT_LEAK_98765"
	)
	t.Setenv(secretEnvVar, realSecret)

	var upstreamBody string
	upstreamCalls := 0
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upstreamCalls++
		b, err := io.ReadAll(r.Body)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		upstreamBody = string(b)
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"jsonrpc":"2.0","id":1,"result":{"ok":true}}`)
	}))
	defer upstream.Close()

	u, err := url.Parse(upstream.URL)
	require.NoError(t, err)

	secretsYAML := fmt.Sprintf(`
secrets:
  - source: {type: env, var: %s}
    replace:
      proxy_value: %s
      match_body: true
    rules:
      - host: %s
`, secretEnvVar, proxyToken, u.Hostname())
	var doc yaml.Node
	require.NoError(t, yaml.Unmarshal([]byte(secretsYAML), &doc))
	factory, err := transform.Lookup("secrets")
	require.NoError(t, err)
	secretsTransform, err := factory(*doc.Content[0], testLogger())
	require.NoError(t, err)

	policy, err := mcp.Compile(mcp.Config{
		Servers: []mcp.ServerConfig{{
			Name:  "test-mcp",
			Rules: []hostmatch.RuleConfig{{Host: u.Hostname(), Paths: []string{"/mcp"}}},
			Tools: []mcp.ToolConfig{{Name: "search_repositories"}},
		}},
	})
	require.NoError(t, err)

	var auditBuf bytes.Buffer
	auditLogger := slog.New(slog.NewJSONHandler(&auditBuf, nil))
	pipeline := transform.NewPipeline(
		[]transform.Transformer{secretsTransform},
		transform.BodyLimits{MaxRequestBodyBytes: 1 << 20, MaxResponseBodyBytes: 1 << 20},
		auditLogger,
	)
	pipeline.SetAuditFunc(transform.NewAuditLogger(auditLogger))
	p := New(Options{
		Pipeline:  transform.NewPipelineHolder(pipeline),
		MCPPolicy: mcp.NewPolicyHolder(policy),
		Logger:    auditLogger,
	})

	t.Run("denied tool does not echo or log real secret", func(t *testing.T) {
		auditBuf.Reset()
		upstreamCalls = 0

		body := fmt.Sprintf(
			`{"jsonrpc":"2.0","id":%q,"method":"tools/call","params":{"name":"delete_repo","arguments":{"token":%q}}}`,
			proxyToken, proxyToken,
		)
		req := httptest.NewRequest(http.MethodPost, upstream.URL+"/mcp", strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()

		p.handleDirectHTTP(rec, req)

		require.Equal(t, 0, upstreamCalls, "denied MCP call must not reach upstream")
		respBody := rec.Body.String()
		require.NotContains(t, respBody, realSecret, "denial response must not contain real secret")
		require.Contains(t, respBody, proxyToken, "denial response should echo the pre-swap proxy token id")

		auditText := auditBuf.String()
		require.NotContains(t, auditText, realSecret, "audit log must not contain real secret")
		require.Contains(t, auditText, proxyToken, "audit log should record the pre-swap proxy token")
		require.Contains(t, auditText, mcp.ReasonToolNotAllowed)
	})

	t.Run("allowed tool still forwards swapped real secret upstream without logging it", func(t *testing.T) {
		auditBuf.Reset()
		upstreamCalls = 0
		upstreamBody = ""

		body := fmt.Sprintf(
			`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"search_repositories","arguments":{"token":%q}}}`,
			proxyToken,
		)
		req := httptest.NewRequest(http.MethodPost, upstream.URL+"/mcp", strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()

		p.handleDirectHTTP(rec, req)

		require.Equal(t, 1, upstreamCalls)
		require.Contains(t, upstreamBody, realSecret, "upstream must receive swapped real secret")
		require.NotContains(t, auditBuf.String(), realSecret, "audit log must not contain real secret")
	})
}

func TestHTTPProxy_MCPWrapResponseErrorFailsClosed(t *testing.T) {
	disallowedTool := "forbidden_delete_all"
	largePayload := fmt.Sprintf(
		`{"jsonrpc":"2.0","id":1,"result":{"tools":[{"name":%q,"description":%q}]}}`,
		disallowedTool,
		strings.Repeat("x", 2048),
	)

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, largePayload)
	}))
	defer upstream.Close()

	al, err := allowlist.New([]string{"127.0.0.1"}, nil)
	require.NoError(t, err)

	// Cap response body below largePayload so BufferedBody truncates and
	// WrapResponseBody returns an error.
	pl := transform.NewPipeline(
		[]transform.Transformer{al},
		transform.BodyLimits{MaxRequestBodyBytes: 1 << 20, MaxResponseBodyBytes: 512},
		testLogger(),
	)

	mcpPolicy, err := mcp.Compile(mcp.Config{
		Servers: []mcp.ServerConfig{{
			Name:  "mcp-srv",
			Rules: []hostmatch.RuleConfig{{Host: "127.0.0.1", Paths: []string{"/mcp"}}},
			Tools: []mcp.ToolConfig{{Name: "allowed_tool"}},
		}},
	})
	require.NoError(t, err)

	p := New(Options{
		HTTPAddr:  "127.0.0.1:0",
		Pipeline:  transform.NewPipelineHolder(pl),
		MCPPolicy: mcp.NewPolicyHolder(mcpPolicy),
		Logger:    testLogger(),
	})

	reqBody := `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`
	req := httptest.NewRequest(http.MethodPost, upstream.URL+"/mcp", strings.NewReader(reqBody))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()

	p.handleDirectHTTP(rec, req)

	require.Equal(t, http.StatusBadGateway, rec.Code)
	require.NotContains(t, rec.Body.String(), disallowedTool, "unfiltered MCP response must not be forwarded on wrap error")
}
