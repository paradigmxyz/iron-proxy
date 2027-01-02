// Package secrets implements a transform that swaps proxy tokens for real
// secrets on outbound requests, scoped to allowed hosts.
package secrets

import (
	"bytes"
	"context"
	"encoding/base64"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"text/template"

	"gopkg.in/yaml.v3"

	"github.com/ironsh/iron-proxy/internal/hostmatch"
	"github.com/ironsh/iron-proxy/internal/transform"
)

func init() {
	transform.Register("secrets", factory)
}

// secretsConfig is the YAML config structure.
type secretsConfig struct {
	Secrets []secretEntry `yaml:"secrets"`
}

type secretEntry struct {
	Source  yaml.Node              `yaml:"source"`
	Rules   []hostmatch.RuleConfig `yaml:"rules"`
	Inject  *injectConfig          `yaml:"inject,omitempty"`
	Replace *replaceConfig         `yaml:"replace,omitempty"`

	// Deprecated top-level fields for backwards compatibility.
	// Users should migrate to the replace block.
	ProxyValue   string   `yaml:"proxy_value,omitempty"`
	MatchHeaders []string `yaml:"match_headers,omitempty"`
	MatchBody    bool     `yaml:"match_body,omitempty"`
	Require      bool     `yaml:"require,omitempty"`
}

type replaceConfig struct {
	ProxyValue   string   `yaml:"proxy_value"`
	MatchHeaders []string `yaml:"match_headers,omitempty"`
	MatchBody    bool     `yaml:"match_body,omitempty"`
	MatchPath    bool     `yaml:"match_path,omitempty"`
	MatchQuery   bool     `yaml:"match_query,omitempty"`
	Require      bool     `yaml:"require,omitempty"`
}

type injectConfig struct {
	Header     string `yaml:"header,omitempty"`
	QueryParam string `yaml:"query_param,omitempty"`
	Formatter  string `yaml:"formatter,omitempty"`
	// Require rejects the request when the secret is unavailable. When
	// false (default), an unavailable secret is skipped silently.
	Require bool `yaml:"require,omitempty"`
}

// resolvedSecret is a secret ready for use after config parsing and source resolution.
type resolvedSecret struct {
	source secretSource
	mode   string // "replace" or "inject"
	rules  []hostmatch.Rule

	// replace mode fields
	proxyValue      string
	proxyValueBytes []byte
	matchHeaders    []headerMatcher // empty = all headers
	hasRegexHeaders bool
	matchBody       bool
	matchPath       bool
	matchQuery      bool
	require         bool

	// inject mode fields
	injectHeader     string
	injectQueryParam string
	formatter        *template.Template // nil = identity (raw value)
}

// headerMatcher selects request headers to scan. Exactly one of name or re is set.
type headerMatcher struct {
	name string         // canonical header name; "" if regex
	re   *regexp.Regexp // nil if literal name match
}

// parseHeaderMatchers compiles match_headers entries. Patterns delimited by
// "/.../" are compiled as case-insensitive regular expressions matched against
// canonical header names; all other entries are literal header names matched
// case-insensitively via canonicalization.
func parseHeaderMatchers(patterns []string, ctx string) ([]headerMatcher, error) {
	if len(patterns) == 0 {
		return nil, nil
	}
	matchers := make([]headerMatcher, 0, len(patterns))
	seenLiterals := make(map[string]struct{}, len(patterns))
	for _, p := range patterns {
		if len(p) >= 2 && strings.HasPrefix(p, "/") && strings.HasSuffix(p, "/") {
			re, err := regexp.Compile("(?i)" + p[1:len(p)-1])
			if err != nil {
				return nil, fmt.Errorf("%s: invalid match_headers regex %q: %w", ctx, p, err)
			}
			matchers = append(matchers, headerMatcher{re: re})
			continue
		}
		canonical := http.CanonicalHeaderKey(p)
		if _, dup := seenLiterals[canonical]; dup {
			continue
		}
		seenLiterals[canonical] = struct{}{}
		matchers = append(matchers, headerMatcher{name: canonical})
	}
	return matchers, nil
}

// formatterData is the template context for inject formatters.
type formatterData struct {
	Value string
}

var formatterFuncs = template.FuncMap{
	"base64": func(parts ...string) string {
		return base64.StdEncoding.EncodeToString([]byte(strings.Join(parts, "")))
	},
}

// Secrets is the transform that swaps proxy tokens for real secrets.
type Secrets struct {
	secrets []resolvedSecret
}

func factory(cfg yaml.Node, logger *slog.Logger) (transform.Transformer, error) {
	var c secretsConfig
	if err := cfg.Decode(&c); err != nil {
		return nil, fmt.Errorf("parsing secrets config: %w", err)
	}
	return newFromConfig(c, defaultRegistry(logger))
}

// defaultRegistry returns the standard set of secret source builders. It is
// used by both the secrets transform's factory and by BuildSource so other
// transforms can compose the same sources.
func defaultRegistry(logger *slog.Logger) sourceBuilderRegistry {
	return sourceBuilderRegistry{
		"env":               newEnvBuilder(logger),
		"file":              newFileBuilder(logger),
		"control_plane":     newControlPlaneBuilder(logger),
		"aws_sm":            newAWSSMBuilder(logger),
		"aws_ssm":           newAWSSSMBuilder(logger),
		"gcp_sm":            newGCPSMBuilder(logger),
		"vault_kv":          newVaultKVBuilder(logger),
		"1password":         newOPBuilder(logger),
		"1password_connect": newOPConnectBuilder(logger),
		"tenant_token":      newTenantTokenBuilder(logger),
	}
}

// BuildSource constructs a secret Source from a yaml node shaped like a
// top-level "source:" block (e.g. {type: env, var: FOO}). It is intended for
// other transforms that want to load their inputs from any registered
// secrets backend (1Password, AWS SM, etc.).
func BuildSource(node yaml.Node, logger *slog.Logger) (Source, error) {
	return resolveSource(defaultRegistry(logger), node)
}

// jsonKeyHint peeks at the optional json_key field, common to every source
// type. When set, the source's value is parsed as a JSON object and the
// single top-level string field at that key is extracted.
type jsonKeyHint struct {
	JSONKey string `yaml:"json_key"`
}

// resolveSource dispatches a source config through the registry and applies
// the optional json_key extraction, which is available to every source type.
func resolveSource(registry sourceBuilderRegistry, node yaml.Node) (secretSource, error) {
	var hint sourceTypeHint
	if err := node.Decode(&hint); err != nil {
		return nil, fmt.Errorf("parsing source type: %w", err)
	}
	if hint.Type == "" {
		return nil, fmt.Errorf("source.type is required")
	}
	builder, ok := registry[hint.Type]
	if !ok {
		return nil, fmt.Errorf("unsupported source type %q", hint.Type)
	}
	src, err := builder.Build(node)
	if err != nil {
		return nil, err
	}
	var jk jsonKeyHint
	if err := node.Decode(&jk); err != nil {
		return nil, fmt.Errorf("parsing json_key: %w", err)
	}
	if jk.JSONKey != "" {
		src = &jsonKeySource{inner: src, key: jk.JSONKey}
	}
	return src, nil
}

// newFromConfig creates a Secrets transform from a parsed config.
func newFromConfig(cfg secretsConfig, registry sourceBuilderRegistry) (*Secrets, error) {
	resolved := make([]resolvedSecret, 0, len(cfg.Secrets))

	for i, entry := range cfg.Secrets {
		// Normalize legacy top-level fields into a replace block.
		replace, inject, err := normalizeEntry(i, &entry)
		if err != nil {
			return nil, err
		}

		source, err := resolveSource(registry, entry.Source)
		if err != nil {
			return nil, fmt.Errorf("secrets[%d]: %w", i, err)
		}

		rules, err := hostmatch.CompileRulesAllowRequireTLS(entry.Rules, fmt.Sprintf("secrets[%d]", i))
		if err != nil {
			return nil, err
		}

		if inject != nil {
			sec := resolvedSecret{
				source:           source,
				mode:             "inject",
				rules:            rules,
				require:          inject.Require,
				injectHeader:     inject.Header,
				injectQueryParam: inject.QueryParam,
			}
			if inject.Formatter != "" {
				tmpl, err := template.New(fmt.Sprintf("secrets[%d]", i)).Funcs(formatterFuncs).Parse(inject.Formatter)
				if err != nil {
					return nil, fmt.Errorf("secrets[%d]: parsing formatter template: %w", i, err)
				}
				sec.formatter = tmpl
			}
			resolved = append(resolved, sec)
		} else {
			matchers, err := parseHeaderMatchers(replace.MatchHeaders, fmt.Sprintf("secrets[%d]", i))
			if err != nil {
				return nil, err
			}
			hasRegex := false
			for _, m := range matchers {
				if m.re != nil {
					hasRegex = true
					break
				}
			}
			resolved = append(resolved, resolvedSecret{
				source:          source,
				mode:            "replace",
				proxyValue:      replace.ProxyValue,
				proxyValueBytes: []byte(replace.ProxyValue),
				matchHeaders:    matchers,
				hasRegexHeaders: hasRegex,
				matchBody:       replace.MatchBody,
				matchPath:       replace.MatchPath,
				matchQuery:      replace.MatchQuery,
				require:         replace.Require,
				rules:           rules,
			})
		}
	}

	return &Secrets{secrets: resolved}, nil
}

// normalizeEntry validates the entry and returns either a replaceConfig or injectConfig.
// It handles legacy top-level fields by normalizing them into a replaceConfig.
func normalizeEntry(i int, entry *secretEntry) (*replaceConfig, *injectConfig, error) {
	hasLegacy := entry.ProxyValue != "" || len(entry.MatchHeaders) > 0 || entry.MatchBody || entry.Require
	hasReplace := entry.Replace != nil
	hasInject := entry.Inject != nil

	// Count how many modes are specified.
	modeCount := 0
	if hasLegacy {
		modeCount++
	}
	if hasReplace {
		modeCount++
	}
	if hasInject {
		modeCount++
	}

	if modeCount == 0 {
		return nil, nil, fmt.Errorf("secrets[%d]: must specify either inject or replace", i)
	}
	if modeCount > 1 {
		if hasLegacy && hasReplace {
			return nil, nil, fmt.Errorf("secrets[%d]: cannot use both top-level proxy_value/match_headers and replace block", i)
		}
		if hasLegacy && hasInject {
			return nil, nil, fmt.Errorf("secrets[%d]: cannot use both top-level proxy_value/match_headers and inject block", i)
		}
		return nil, nil, fmt.Errorf("secrets[%d]: cannot specify both inject and replace", i)
	}

	if hasInject {
		if err := validateInject(i, entry.Inject); err != nil {
			return nil, nil, err
		}
		return nil, entry.Inject, nil
	}

	if hasReplace {
		if entry.Replace.ProxyValue == "" {
			return nil, nil, fmt.Errorf("secrets[%d]: replace.proxy_value is required", i)
		}
		return entry.Replace, nil, nil
	}

	// Legacy top-level fields: normalize into replaceConfig.
	if entry.ProxyValue == "" {
		return nil, nil, fmt.Errorf("secrets[%d]: proxy_value is required", i)
	}
	return &replaceConfig{
		ProxyValue:   entry.ProxyValue,
		MatchHeaders: entry.MatchHeaders,
		MatchBody:    entry.MatchBody,
		Require:      entry.Require,
	}, nil, nil
}

func validateInject(i int, cfg *injectConfig) error {
	hasHeader := cfg.Header != ""
	hasQuery := cfg.QueryParam != ""

	if !hasHeader && !hasQuery {
		return fmt.Errorf("secrets[%d]: inject must specify either header or query_param", i)
	}
	if hasHeader && hasQuery {
		return fmt.Errorf("secrets[%d]: inject cannot specify both header and query_param", i)
	}
	return nil
}

func (s *Secrets) Name() string { return "secrets" }

func (s *Secrets) TransformRequest(ctx context.Context, tctx *transform.TransformContext, req *http.Request) (*transform.TransformResult, error) {
	type secretRecord struct {
		Secret    string   `json:"secret"`
		Locations []string `json:"locations"`
	}
	var swapped, injected []secretRecord
	var unavailable []string
	// The MITM tunnel preflight is the synthetic CONNECT from tunnelTransformCheck.
	// It never carries the proxy token, and the proxy does not send it upstream.
	// Skip the entry before resolving the secret: an unavailable source must not
	// reject the preflight, and the real value must not be fetched or injected.
	// A CONNECT on the direct listener, a CONNECT inside the tunnel, and an
	// sni-only preflight are not this case. Those still have to present the token.
	mitmPreflight := tctx.TunnelPreflight && tctx.Mode == transform.ModeMITM

	for _, sec := range s.secrets {
		if !hostmatch.MatchAnyRule(sec.rules, req) {
			continue
		}
		if mitmPreflight {
			continue
		}

		name := sec.source.Name()
		realValue, err := sec.source.Get(ctx)
		if err != nil {
			if sec.require {
				tctx.Annotate("rejected", name)
				tctx.Annotate("reject_reason", "secret_unavailable")
				return &transform.TransformResult{Action: transform.ActionReject}, nil
			}
			unavailable = append(unavailable, name)
			continue
		}

		if sec.mode == "inject" {
			locations, err := s.injectSecret(req, &sec, realValue)
			if err != nil {
				return nil, fmt.Errorf("injecting secret %q: %w", name, err)
			}
			if len(locations) > 0 {
				injected = append(injected, secretRecord{Secret: name, Locations: locations})
			}
			continue
		}

		var locations []string
		locations = append(locations, s.swapHeaders(req, &sec, realValue)...)

		if sec.matchQuery {
			locations = append(locations, s.swapQuery(req, &sec, realValue)...)
		}

		if sec.matchPath {
			if loc := s.swapPath(req, &sec, realValue); loc != "" {
				locations = append(locations, loc)
			}
		}

		if sec.matchBody {
			if loc := s.swapBody(req, &sec, realValue); loc != "" {
				locations = append(locations, loc)
			}
		}

		if len(locations) > 0 {
			swapped = append(swapped, secretRecord{Secret: name, Locations: locations})
		} else if sec.require {
			tctx.Annotate("rejected", name)
			return &transform.TransformResult{Action: transform.ActionReject}, nil
		}
	}

	if len(swapped) > 0 {
		tctx.Annotate("swapped", swapped)
	}
	if len(injected) > 0 {
		tctx.Annotate("injected", injected)
	}
	if len(unavailable) > 0 {
		tctx.Annotate("secret_unavailable", unavailable)
	}

	return &transform.TransformResult{Action: transform.ActionContinue}, nil
}

func (s *Secrets) injectSecret(req *http.Request, sec *resolvedSecret, realValue string) ([]string, error) {
	formatted, err := s.formatValue(sec, realValue)
	if err != nil {
		return nil, err
	}

	var locations []string
	if sec.injectHeader != "" {
		if formatted == "" {
			req.Header.Del(sec.injectHeader)
		} else {
			req.Header.Set(sec.injectHeader, formatted)
			locations = append(locations, "header:"+sec.injectHeader)
		}
	}
	if sec.injectQueryParam != "" {
		q, err := url.ParseQuery(req.URL.RawQuery)
		if err != nil {
			return nil, fmt.Errorf("parsing request query: %w", err)
		}
		if formatted == "" {
			if q.Has(sec.injectQueryParam) {
				q.Del(sec.injectQueryParam)
				req.URL.RawQuery = q.Encode()
			}
		} else {
			q.Set(sec.injectQueryParam, formatted)
			req.URL.RawQuery = q.Encode()
			locations = append(locations, "query:"+sec.injectQueryParam)
		}
	}
	return locations, nil
}

func (s *Secrets) formatValue(sec *resolvedSecret, realValue string) (string, error) {
	if sec.formatter == nil {
		return realValue, nil
	}
	var buf strings.Builder
	if err := sec.formatter.Execute(&buf, formatterData{Value: realValue}); err != nil {
		return "", fmt.Errorf("executing formatter: %w", err)
	}
	return buf.String(), nil
}

func (s *Secrets) TransformResponse(_ context.Context, _ *transform.TransformContext, _ *http.Request, _ *http.Response) (*transform.TransformResult, error) {
	return &transform.TransformResult{Action: transform.ActionContinue}, nil
}

func (s *Secrets) swapHeaders(req *http.Request, sec *resolvedSecret, realValue string) []string {
	var locations []string
	swapValues := func(canonical string, vals []string) {
		for i, v := range vals {
			if replaced, ok := swapHeaderValue(canonical, v, sec.proxyValue, realValue); ok {
				vals[i] = replaced
				locations = append(locations, "header:"+canonical)
			}
		}
	}

	if len(sec.matchHeaders) == 0 {
		for name, vals := range req.Header {
			swapValues(name, vals)
		}
		return locations
	}

	// Literal matchers are deduplicated at config load time, and a single
	// regex matcher visits each header in req.Header at most once. Only
	// allocate a dedup set when multiple matchers include at least one regex.
	if !sec.hasRegexHeaders {
		for _, m := range sec.matchHeaders {
			if vals := req.Header[m.name]; len(vals) > 0 {
				swapValues(m.name, vals)
			}
		}
		return locations
	}

	if len(sec.matchHeaders) == 1 {
		re := sec.matchHeaders[0].re
		for name, vals := range req.Header {
			if re.MatchString(name) {
				swapValues(name, vals)
			}
		}
		return locations
	}

	processed := make(map[string]struct{}, len(sec.matchHeaders))
	swap := func(canonical string) {
		if _, done := processed[canonical]; done {
			return
		}
		processed[canonical] = struct{}{}
		if vals := req.Header[canonical]; len(vals) > 0 {
			swapValues(canonical, vals)
		}
	}
	for _, m := range sec.matchHeaders {
		if m.re != nil {
			for name := range req.Header {
				if m.re.MatchString(name) {
					swap(name)
				}
			}
			continue
		}
		swap(m.name)
	}
	return locations
}

// swapHeaderValue replaces proxyValue with realValue in a single header value,
// reporting whether any replacement occurred. For Authorization headers with
// HTTP Basic auth, the base64 payload is decoded once, checked, replaced, and
// re-encoded.
func swapHeaderValue(headerName, value, proxyValue, realValue string) (string, bool) {
	if strings.EqualFold(headerName, "Authorization") {
		if decoded, ok := decodeBasicAuth(value); ok {
			if !strings.Contains(decoded, proxyValue) {
				return value, false
			}
			replaced := strings.ReplaceAll(decoded, proxyValue, realValue)
			return "Basic " + base64.StdEncoding.EncodeToString([]byte(replaced)), true
		}
	}
	if !strings.Contains(value, proxyValue) {
		return value, false
	}
	return strings.ReplaceAll(value, proxyValue, realValue), true
}

// decodeBasicAuth extracts and base64-decodes the payload from a "Basic ..."
// Authorization header value. Returns the decoded string and true on success.
func decodeBasicAuth(value string) (string, bool) {
	after, ok := strings.CutPrefix(value, "Basic ")
	if !ok {
		return "", false
	}
	decoded, err := base64.StdEncoding.DecodeString(after)
	if err != nil {
		return "", false
	}
	return string(decoded), true
}

func (s *Secrets) swapQuery(req *http.Request, sec *resolvedSecret, realValue string) []string {
	raw := req.URL.RawQuery
	if raw == "" || !strings.Contains(raw, sec.proxyValue) {
		return nil
	}

	params, err := url.ParseQuery(raw)
	if err != nil {
		return nil
	}

	var locations []string
	for key, vals := range params {
		for i, v := range vals {
			if strings.Contains(v, sec.proxyValue) {
				params[key][i] = strings.ReplaceAll(v, sec.proxyValue, realValue)
				locations = append(locations, "query:"+key)
			}
		}
	}

	if len(locations) > 0 {
		req.URL.RawQuery = params.Encode()
	}
	return locations
}

func (s *Secrets) swapPath(req *http.Request, sec *resolvedSecret, realValue string) string {
	path := req.URL.Path
	if path == "" || !strings.Contains(path, sec.proxyValue) {
		return ""
	}
	newPath := strings.ReplaceAll(path, sec.proxyValue, realValue)
	req.URL.RawPath = swapRawPath(req.URL.RawPath, newPath, sec.proxyValue, realValue)
	req.URL.Path = newPath
	return "path"
}

// swapRawPath swaps the proxy value in the encoded form of the path too, so
// percent-encoded bytes elsewhere in the path (such as "%2F" in an object
// name) reach the upstream unchanged. It returns "" when the result would not
// be a valid encoding of newPath, or would match net/http's default encoding
// anyway; net/http then derives the encoding from Path.
func swapRawPath(rawPath, newPath, proxyValue, realValue string) string {
	if rawPath == "" {
		return ""
	}
	escapedReal := (&url.URL{Path: realValue}).EscapedPath()
	newRawPath := strings.ReplaceAll(rawPath, proxyValue, escapedReal)
	if decoded, err := url.PathUnescape(newRawPath); err != nil || decoded != newPath {
		return ""
	}
	if newRawPath == (&url.URL{Path: newPath}).EscapedPath() {
		return ""
	}
	return newRawPath
}

func (s *Secrets) swapBody(req *http.Request, sec *resolvedSecret, realValue string) string {
	if req.Body == nil {
		return ""
	}

	body := transform.RequireBufferedBody(req.Body)
	data, err := body.Bytes()
	if err != nil {
		return ""
	}

	proxyBytes := sec.proxyValueBytes
	if len(proxyBytes) == 0 {
		proxyBytes = []byte(sec.proxyValue)
	}
	if !bytes.Contains(data, proxyBytes) {
		return ""
	}

	replaced := bytes.ReplaceAll(data, proxyBytes, []byte(realValue))
	body.ReplaceBuffered(replaced)
	return "body"
}
