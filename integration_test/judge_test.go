package integration_test

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// TestJudgeAnthropic exercises the judge transform's path-based policy
// against a local mock Anthropic API. /allowed passes, /denied is rejected.
func TestJudgeAnthropic(t *testing.T) {
	runJudgePathPolicy(t, "judge_pipeline.yaml", "anthropic", "ANTHROPIC_API_KEY")
}

// TestJudgeAnthropicBody verifies the judge inspects the request body in its
// envelope against a local mock Anthropic backend.
func TestJudgeAnthropicBody(t *testing.T) {
	runJudgeBodyPolicy(t, "judge_body.yaml", "anthropic", "ANTHROPIC_API_KEY")
}

// TestJudgeOpenAI is the OpenAI equivalent of TestJudgeAnthropic.
func TestJudgeOpenAI(t *testing.T) {
	runJudgePathPolicy(t, "judge_openai_pipeline.yaml", "openai", "OPENAI_API_KEY")
}

// TestJudgeOpenAIBody is the OpenAI equivalent of TestJudgeAnthropicBody.
func TestJudgeOpenAIBody(t *testing.T) {
	runJudgeBodyPolicy(t, "judge_openai_body.yaml", "openai", "OPENAI_API_KEY")
}

func runJudgePathPolicy(t *testing.T, configTemplate, provider, envVarName string) {
	f := setupJudgeFixture(t, configTemplate, provider, envVarName, func(userContent string) (string, string) {
		var env struct {
			URL string `json:"url"`
		}
		if err := json.Unmarshal([]byte(userContent), &env); err == nil && strings.HasSuffix(env.URL, "/allowed") {
			return "ALLOW", "path is /allowed"
		}
		return "DENY", "path is not /allowed"
	})

	t.Run("allow_decision_passes_through", func(t *testing.T) {
		resp := f.do(t, "GET", "/allowed", "")
		defer resp.Body.Close()
		body, _ := io.ReadAll(resp.Body)

		require.Equal(t, http.StatusOK, resp.StatusCode, "/allowed should reach upstream; body=%q", string(body))
		require.Equal(t, "/allowed", f.expectHit(t).path)
	})

	t.Run("deny_decision_returns_403", func(t *testing.T) {
		resp := f.do(t, "GET", "/denied", "")
		defer resp.Body.Close()
		_, _ = io.Copy(io.Discard, resp.Body)

		require.Equal(t, http.StatusForbidden, resp.StatusCode, "/denied should be rejected by the judge")
		f.expectNoHit(t)
	})
}

func runJudgeBodyPolicy(t *testing.T, configTemplate, provider, envVarName string) {
	f := setupJudgeFixture(t, configTemplate, provider, envVarName, func(userContent string) (string, string) {
		var env struct {
			Body string `json:"body"`
		}
		if err := json.Unmarshal([]byte(userContent), &env); err != nil {
			return "DENY", "unparseable envelope"
		}
		if strings.Contains(strings.ToLower(env.Body), "banana") {
			return "DENY", "body contains banana"
		}
		return "ALLOW", "body does not contain banana"
	})

	t.Run("clean_body_allowed", func(t *testing.T) {
		resp := f.do(t, "POST", "/submit", "I would like to order some apples and pears.")
		defer resp.Body.Close()
		_, _ = io.Copy(io.Discard, resp.Body)

		require.Equal(t, http.StatusOK, resp.StatusCode)
		require.Contains(t, f.expectHit(t).body, "apples")
	})

	t.Run("banana_body_denied", func(t *testing.T) {
		resp := f.do(t, "POST", "/submit", "Please send three bananas to my address.")
		defer resp.Body.Close()
		_, _ = io.Copy(io.Discard, resp.Body)

		require.Equal(t, http.StatusForbidden, resp.StatusCode)
		f.expectNoHit(t)
	})
}

type upstreamHit struct {
	path string
	body string
}

type judgeFixture struct {
	proxyAddr    string
	upstreamHost string
	hits         chan upstreamHit
}

// setupJudgeFixture boots a local upstream, a local mock LLM inference server,
// and an iron-proxy instance configured from the named testdata template.
func setupJudgeFixture(
	t *testing.T,
	configTemplate, provider, envVarName string,
	decide func(userContent string) (decision, reason string),
) *judgeFixture {
	t.Helper()
	const dummyAPIKey = "test-judge-api-key"

	llmServer := startMockLLMServer(t, provider, dummyAPIKey, decide)

	hits := make(chan upstreamHit, 8)
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		hits <- upstreamHit{path: r.URL.Path, body: string(body)}
		w.WriteHeader(http.StatusOK)
		_, _ = fmt.Fprintln(w, "upstream-ok")
	}))
	t.Cleanup(upstream.Close)

	cfgPath := renderConfig(t, t.TempDir(), configTemplate, map[string]string{
		"LLMBaseURL": llmServer.URL,
	})
	proxy := startProxy(t, proxyBinary(t), cfgPath, []string{envVarName + "=" + dummyAPIKey})

	return &judgeFixture{
		proxyAddr:    proxy.HTTPAddr,
		upstreamHost: upstream.Listener.Addr().String(),
		hits:         hits,
	}
}

func startMockLLMServer(
	t *testing.T,
	provider, expectedKey string,
	decide func(userContent string) (decision, reason string),
) *httptest.Server {
	t.Helper()

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			http.Error(w, "read error", http.StatusBadRequest)
			return
		}

		switch provider {
		case "anthropic":
			if r.URL.Path != "/v1/messages" {
				http.Error(w, "unexpected path", http.StatusNotFound)
				return
			}
			if r.Header.Get("x-api-key") != expectedKey {
				http.Error(w, "unauthorized", http.StatusUnauthorized)
				return
			}
			var req struct {
				Model    string `json:"model"`
				Messages []struct {
					Role    string `json:"role"`
					Content string `json:"content"`
				} `json:"messages"`
			}
			if err := json.Unmarshal(body, &req); err != nil || len(req.Messages) == 0 {
				http.Error(w, "bad request", http.StatusBadRequest)
				return
			}
			decision, reason := decide(req.Messages[len(req.Messages)-1].Content)
			verdict, _ := json.Marshal(map[string]string{"decision": decision, "reason": reason})
			resp := map[string]any{
				"model": req.Model,
				"content": []map[string]string{
					{"type": "text", "text": string(verdict)},
				},
				"usage": map[string]int{"input_tokens": 10, "output_tokens": 5},
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(resp) // test mock response write

		case "openai":
			if r.URL.Path != "/v1/chat/completions" {
				http.Error(w, "unexpected path", http.StatusNotFound)
				return
			}
			if r.Header.Get("Authorization") != "Bearer "+expectedKey {
				http.Error(w, "unauthorized", http.StatusUnauthorized)
				return
			}
			var req struct {
				Model    string `json:"model"`
				Messages []struct {
					Role    string `json:"role"`
					Content string `json:"content"`
				} `json:"messages"`
			}
			if err := json.Unmarshal(body, &req); err != nil || len(req.Messages) == 0 {
				http.Error(w, "bad request", http.StatusBadRequest)
				return
			}
			decision, reason := decide(req.Messages[len(req.Messages)-1].Content)
			verdict, _ := json.Marshal(map[string]string{"decision": decision, "reason": reason})
			resp := map[string]any{
				"model": req.Model,
				"choices": []map[string]any{
					{"message": map[string]string{"role": "assistant", "content": string(verdict)}},
				},
				"usage": map[string]int{"prompt_tokens": 10, "completion_tokens": 5},
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(resp) // test mock response write

		default:
			http.Error(w, "unknown provider", http.StatusBadRequest)
		}
	}))
	t.Cleanup(srv.Close)
	return srv
}

func (f *judgeFixture) do(t *testing.T, method, path, body string) *http.Response {
	t.Helper()
	var r io.Reader
	if body != "" {
		r = strings.NewReader(body)
	}
	req, err := http.NewRequest(method, "http://"+f.proxyAddr+path, r)
	require.NoError(t, err)
	req.Host = f.upstreamHost
	if body != "" {
		req.Header.Set("Content-Type", "text/plain")
	}
	resp, err := http.DefaultClient.Do(req)
	require.NoError(t, err)
	return resp
}

func (f *judgeFixture) expectHit(t *testing.T) upstreamHit {
	t.Helper()
	select {
	case hit := <-f.hits:
		return hit
	default:
		t.Fatal("upstream was not reached")
		return upstreamHit{}
	}
}

func (f *judgeFixture) expectNoHit(t *testing.T) {
	t.Helper()
	select {
	case hit := <-f.hits:
		t.Fatalf("upstream should not have been reached; got hit %+v", hit)
	default:
	}
}
