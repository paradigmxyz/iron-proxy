// Portions adapted from CrabTrap (https://github.com/brexhq/CrabTrap)
// Copyright (c) 2026 Brex, LLC
// Licensed under MIT

package judge

import (
	_ "embed"
	"encoding/json"
	"fmt"
	"net/http"
	"sort"
	"strings"
	"unicode/utf8"
)

// Envelope byte caps.
const (
	MaxBodyBytes        = 16384
	MaxURLBytes         = 2048
	MaxHeaderBytes      = 4096
	MaxHeaderValueBytes = 512
)

//go:embed system_prompt.md
var systemPromptTemplate string

// priorityHeaders defeats header-inflation attacks: even when the envelope
// budget is exhausted by junk headers, security-relevant headers are emitted
// first so the LLM sees them. Order groups identity/routing, then content
// shape, then credentials.
var priorityHeaders = []string{
	"Host",
	"Origin",
	"Referer",
	"X-Forwarded-For",
	"X-Forwarded-Host",
	"Content-Type",
	"Content-Length",
	"Content-Encoding",
	"Transfer-Encoding",
	"Authorization",
	"Cookie",
}

var (
	priorityHeadersCanonical = func() []string {
		out := make([]string, len(priorityHeaders))
		for i, h := range priorityHeaders {
			out[i] = http.CanonicalHeaderKey(h)
		}
		return out
	}()
	prioritySet = func() map[string]bool {
		s := make(map[string]bool, len(priorityHeadersCanonical))
		for _, h := range priorityHeadersCanonical {
			s[h] = true
		}
		return s
	}()
)

// headerKV is an ordered header entry. A slice preserves priority ordering in
// the marshaled JSON, which a map would not.
type headerKV struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

// requestEnvelope is the JSON payload sent to the LLM describing the HTTP request.
type requestEnvelope struct {
	Method  string     `json:"method"`
	URL     string     `json:"url"`
	Host    string     `json:"host"`
	Headers []headerKV `json:"headers"`
	Body    string     `json:"body,omitempty"`
}

// Decision is the parsed JSON object returned by the LLM.
type Decision struct {
	Decision string `json:"decision"`
	Reason   string `json:"reason"`
}

// buildSystemPrompt renders the embedded template with the operator's policy
// JSON-escaped. The escape is the primary defense against a policy that
// contains quotes, braces, newlines, or prompt-injection-shaped text.
func buildSystemPrompt(policy string) string {
	escaped, err := json.Marshal(policy)
	if err != nil {
		// json.Marshal of a string cannot fail.
		escaped = []byte(`""`)
	}
	return fmt.Sprintf(systemPromptTemplate, string(escaped))
}

// buildEnvelope serializes the request into the JSON envelope sent to the LLM.
// It fails closed (returns an error) if any part of the request was truncated
// or if the body contains non-UTF-8 bytes, so uninspected content cannot bypass
// the judge.
func buildEnvelope(req *http.Request, body []byte, bodyTruncated bool) ([]byte, error) {
	if bodyTruncated {
		return nil, fmt.Errorf("request body exceeds %d byte inspection limit", MaxBodyBytes)
	}

	urlStr := ""
	if req.URL != nil {
		urlStr = req.URL.String()
	}
	if len(urlStr) > MaxURLBytes {
		return nil, fmt.Errorf("request URL exceeds %d byte inspection limit (%d bytes)", MaxURLBytes, len(urlStr))
	}

	headers, err := collectHeaders(req.Header)
	if err != nil {
		return nil, err
	}

	env := requestEnvelope{
		Method:  req.Method,
		URL:     urlStr,
		Host:    req.Host,
		Headers: headers,
	}

	if len(body) > 0 {
		if !utf8.Valid(body) {
			return nil, fmt.Errorf("request body contains non-UTF-8 bytes")
		}
		env.Body = string(body)
	}

	return json.Marshal(env)
}

func collectHeaders(h http.Header) ([]headerKV, error) {
	if len(h) == 0 {
		return nil, nil
	}

	var out []headerKV
	used := 0

	emit := func(name, value string) error {
		if len(value) > MaxHeaderValueBytes {
			return fmt.Errorf("request header %q exceeds %d byte value inspection limit (%d bytes)", name, MaxHeaderValueBytes, len(value))
		}
		cost := len(name) + len(value)
		if used+cost > MaxHeaderBytes {
			return fmt.Errorf("request headers exceed %d byte inspection limit", MaxHeaderBytes)
		}
		used += cost
		out = append(out, headerKV{Name: name, Value: value})
		return nil
	}

	canonical := make(map[string][]string, len(h))
	for k, vs := range h {
		ck := http.CanonicalHeaderKey(k)
		canonical[ck] = append(canonical[ck], vs...)
	}

	for _, cname := range priorityHeadersCanonical {
		vs, ok := canonical[cname]
		if !ok || len(vs) == 0 {
			continue
		}
		if err := emit(cname, joinHeader(vs)); err != nil {
			return nil, err
		}
	}

	// Phase 2: remaining headers, alphabetical.
	var remaining []string
	for k := range canonical {
		if prioritySet[k] {
			continue
		}
		remaining = append(remaining, k)
	}
	sort.Strings(remaining)
	for _, k := range remaining {
		if err := emit(k, joinHeader(canonical[k])); err != nil {
			return nil, err
		}
	}

	return out, nil
}

// joinHeader joins multi-valued headers with ", " so the canonical form is
// preserved when we emit a single slot per header name.
func joinHeader(vs []string) string {
	return strings.Join(vs, ", ")
}

// parseDecision strips optional Markdown code fences, unmarshals the JSON, and
// validates the decision value. Unknown decision values or malformed JSON
// return an error so the caller applies the configured fallback.
func parseDecision(raw string) (Decision, error) {
	s := strings.TrimSpace(raw)
	s = stripCodeFence(s)

	var d Decision
	if err := json.Unmarshal([]byte(s), &d); err != nil {
		return Decision{}, fmt.Errorf("parsing decision: %w", err)
	}

	d.Decision = strings.ToUpper(strings.TrimSpace(d.Decision))
	switch d.Decision {
	case decisionAllow, decisionDeny:
		return d, nil
	default:
		return Decision{}, fmt.Errorf("unknown decision value: %q", d.Decision)
	}
}

// stripCodeFence removes optional triple-backtick fences, including the
// ```json variant. Returns the inner content unchanged if no fence is present.
func stripCodeFence(s string) string {
	if !strings.HasPrefix(s, "```") {
		return s
	}
	s = strings.TrimPrefix(s, "```")
	if rest, ok := trimPrefixFold(s, "json"); ok {
		s = rest
	}
	s = strings.TrimLeft(s, " \t\r\n")
	s = strings.TrimSuffix(s, "```")
	return strings.TrimSpace(s)
}

func trimPrefixFold(s, prefix string) (string, bool) {
	if len(s) < len(prefix) {
		return s, false
	}
	if strings.EqualFold(s[:len(prefix)], prefix) {
		return s[len(prefix):], true
	}
	return s, false
}
