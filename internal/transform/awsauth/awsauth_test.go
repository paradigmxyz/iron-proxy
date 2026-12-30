package awsauth

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"testing/iotest"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	v4 "github.com/aws/aws-sdk-go-v2/aws/signer/v4"
	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v3"

	"github.com/ironsh/iron-proxy/internal/transform"
	"github.com/ironsh/iron-proxy/internal/transform/secrets"
)

type staticSource struct {
	name  string
	value string
	err   error
	calls atomic.Int64
}

func (s *staticSource) Name() string { return s.name }
func (s *staticSource) Get(context.Context) (string, error) {
	s.calls.Add(1)
	return s.value, s.err
}

// mapBuilder dispatches each credential node to a source keyed by the node's
// "var" field. The integration test config writes env-shaped sources so we can
// reuse the same shape.
func mapBuilder(srcs map[string]secrets.Source) sourceBuilder {
	return func(n yaml.Node, _ *slog.Logger) (secrets.Source, error) {
		var c struct {
			Var string `yaml:"var"`
		}
		if err := n.Decode(&c); err != nil {
			return nil, err
		}
		src, ok := srcs[c.Var]
		if !ok {
			return nil, fmt.Errorf("no test source for var %q", c.Var)
		}
		return src, nil
	}
}

func yamlFromString(t *testing.T, src string) yaml.Node {
	t.Helper()
	var node yaml.Node
	require.NoError(t, yaml.Unmarshal([]byte(src), &node))
	return *node.Content[0]
}

func newContext() *transform.TransformContext {
	return &transform.TransformContext{Mode: transform.ModeMITM, Logger: slog.Default()}
}

// signedRequest builds a request and pre-signs it with placeholder credentials
// for (region, service), mimicking what an AWS SDK would emit. The transform
// is expected to strip this placeholder signature and re-sign.
func signedRequest(t *testing.T, method, rawURL, region, service string, body []byte, maxBytes int64) *http.Request {
	t.Helper()
	return signedRequestWithKey(t, "AKIAIOSFODNN7EXAMPLE", method, rawURL, region, service, body, maxBytes)
}

func signedRequestWithKey(t *testing.T, accessKeyID, method, rawURL, region, service string, body []byte, maxBytes int64) *http.Request {
	t.Helper()
	var bodyReader io.Reader = http.NoBody
	if body != nil {
		bodyReader = bytes.NewReader(body)
	}
	req, err := http.NewRequest(method, rawURL, bodyReader)
	require.NoError(t, err)
	if body == nil {
		req.Body = transform.NewBufferedBody(http.NoBody, maxBytes)
	} else {
		req.Body = transform.NewBufferedBody(io.NopCloser(bytes.NewReader(body)), maxBytes)
		req.ContentLength = int64(len(body))
	}

	hash := emptyPayloadSHA256
	if len(body) > 0 {
		hash = sha256Hex(body)
	}
	signer := v4.NewSigner()
	creds := aws.Credentials{
		AccessKeyID:     accessKeyID,
		SecretAccessKey: "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
	}
	require.NoError(t, signer.SignHTTP(context.Background(), creds, req, hash, service, region, time.Date(2025, 1, 1, 0, 0, 0, 0, time.UTC)))
	return req
}

func buildTransformWith(t *testing.T, cfgYAML string, build sourceBuilder) *AWSAuth {
	t.Helper()
	return buildTransformWithBoth(t, cfgYAML, build, errCredBuilder)
}

func buildTransformWithBoth(t *testing.T, cfgYAML string, build sourceBuilder, buildCreds credentialsProviderBuilder) *AWSAuth {
	t.Helper()
	var c config
	node := yamlFromString(t, cfgYAML)
	require.NoError(t, node.Decode(&c))
	a, err := newFromConfig(c, slog.Default(), build, buildCreds)
	require.NoError(t, err)
	return a
}

// errCredBuilder fails if invoked. Used in tests that exercise the legacy
// static path so an accidental credentials_provider entry is caught.
func errCredBuilder(yaml.Node, *slog.Logger) (aws.CredentialsProvider, error) {
	return nil, fmt.Errorf("credentials_provider builder must not be called in this test")
}

// stubCredsProvider returns canned credentials.
type stubCredsProvider struct {
	creds aws.Credentials
	err   error
	calls atomic.Int64
}

func (p *stubCredsProvider) Retrieve(context.Context) (aws.Credentials, error) {
	p.calls.Add(1)
	return p.creds, p.err
}

func stubCredBuilder(p aws.CredentialsProvider) credentialsProviderBuilder {
	return func(yaml.Node, *slog.Logger) (aws.CredentialsProvider, error) { return p, nil }
}

const minimalYAML = `
access_key_id:     {type: env, var: AWS_ACCESS_KEY_ID}
secret_access_key: {type: env, var: AWS_SECRET_ACCESS_KEY}
rules:
  - host: "*.amazonaws.com"
`

func TestNewFromConfig(t *testing.T) {
	srcs := map[string]secrets.Source{
		"AWS_ACCESS_KEY_ID":     &staticSource{name: "access", value: "AKIA"},
		"AWS_SECRET_ACCESS_KEY": &staticSource{name: "secret", value: "shh"},
	}

	t.Run("missing access key", func(t *testing.T) {
		var c config
		node := yamlFromString(t, `
secret_access_key: {type: env, var: AWS_SECRET_ACCESS_KEY}
rules:
  - host: "*.amazonaws.com"
`)
		require.NoError(t, node.Decode(&c))
		_, err := newFromConfig(c, slog.Default(), mapBuilder(srcs), errCredBuilder)
		require.ErrorContains(t, err, "access_key_id is required")
	})

	t.Run("missing rules", func(t *testing.T) {
		var c config
		node := yamlFromString(t, `
access_key_id:     {type: env, var: AWS_ACCESS_KEY_ID}
secret_access_key: {type: env, var: AWS_SECRET_ACCESS_KEY}
`)
		require.NoError(t, node.Decode(&c))
		_, err := newFromConfig(c, slog.Default(), mapBuilder(srcs), errCredBuilder)
		require.ErrorContains(t, err, `at least one entry in "rules" is required`)
	})

	t.Run("valid minimal config", func(t *testing.T) {
		a := buildTransformWith(t, minimalYAML, mapBuilder(srcs))
		require.Len(t, a.accounts, 1)
		require.Equal(t, "static", a.accounts[0].credsKind())
		require.Nil(t, a.accounts[0].allowedRegions)
		require.Nil(t, a.accounts[0].allowedServices)
	})

	t.Run("rejects both static and credentials_provider", func(t *testing.T) {
		var c config
		node := yamlFromString(t, `
access_key_id:     {type: env, var: AWS_ACCESS_KEY_ID}
secret_access_key: {type: env, var: AWS_SECRET_ACCESS_KEY}
credentials_provider:
  type: workload_identity
rules:
  - host: "*.amazonaws.com"
`)
		require.NoError(t, node.Decode(&c))
		_, err := newFromConfig(c, slog.Default(), mapBuilder(srcs), errCredBuilder)
		require.ErrorContains(t, err, "not both")
	})

	t.Run("rejects neither static nor credentials_provider", func(t *testing.T) {
		var c config
		node := yamlFromString(t, `
rules:
  - host: "*.amazonaws.com"
`)
		require.NoError(t, node.Decode(&c))
		_, err := newFromConfig(c, slog.Default(), mapBuilder(srcs), errCredBuilder)
		require.ErrorContains(t, err, "requires either")
	})

	t.Run("credentials_provider builds workload_identity path", func(t *testing.T) {
		var c config
		node := yamlFromString(t, `
credentials_provider:
  type: workload_identity
rules:
  - host: "*.amazonaws.com"
`)
		require.NoError(t, node.Decode(&c))
		stub := &stubCredsProvider{creds: aws.Credentials{AccessKeyID: "AKIA", SecretAccessKey: "shh"}}
		a, err := newFromConfig(c, slog.Default(), mapBuilder(srcs), stubCredBuilder(stub))
		require.NoError(t, err)
		require.Len(t, a.accounts, 1)
		require.Equal(t, "workload_identity", a.accounts[0].credsKind())
	})

	t.Run("allow lists compiled into sets", func(t *testing.T) {
		a := buildTransformWith(t, `
access_key_id:     {type: env, var: AWS_ACCESS_KEY_ID}
secret_access_key: {type: env, var: AWS_SECRET_ACCESS_KEY}
allowed_regions:  ["us-east-1", "eu-west-1"]
allowed_services: ["bedrock", "s3"]
rules:
  - host: "*.amazonaws.com"
`, mapBuilder(srcs))
		require.Len(t, a.accounts, 1)
		require.Contains(t, a.accounts[0].allowedRegions, "us-east-1")
		require.Contains(t, a.accounts[0].allowedRegions, "eu-west-1")
		require.Contains(t, a.accounts[0].allowedServices, "bedrock")
		require.Contains(t, a.accounts[0].allowedServices, "s3")
	})
}

func TestParseInboundScope(t *testing.T) {
	t.Run("extracts region and service from Authorization header", func(t *testing.T) {
		req, err := http.NewRequest(http.MethodGet, "https://example.com/", nil)
		require.NoError(t, err)
		req.Header.Set("Authorization", "AWS4-HMAC-SHA256 Credential=AKIA.../20250102/us-east-1/bedrock/aws4_request, SignedHeaders=host;x-amz-date, Signature=deadbeef")

		scope, err := parseInboundScope(req)
		require.NoError(t, err)
		require.Equal(t, "us-east-1", scope.region)
		require.Equal(t, "bedrock", scope.service)
	})

	t.Run("extracts from X-Amz-Credential query param (pre-signed URL)", func(t *testing.T) {
		req, err := http.NewRequest(http.MethodGet, "https://example.com/?X-Amz-Credential=AKIA...%2F20250102%2Feu-west-1%2Fs3%2Faws4_request&X-Amz-Signature=abc", nil)
		require.NoError(t, err)

		scope, err := parseInboundScope(req)
		require.NoError(t, err)
		require.Equal(t, "eu-west-1", scope.region)
		require.Equal(t, "s3", scope.service)
	})

	t.Run("rejects request with no signature", func(t *testing.T) {
		req, err := http.NewRequest(http.MethodGet, "https://example.com/", nil)
		require.NoError(t, err)
		_, err = parseInboundScope(req)
		require.ErrorIs(t, err, errNoSigV4)
	})

	t.Run("rejects non-sigv4 Authorization header", func(t *testing.T) {
		req, err := http.NewRequest(http.MethodGet, "https://example.com/", nil)
		require.NoError(t, err)
		req.Header.Set("Authorization", "Bearer abc")
		_, err = parseInboundScope(req)
		require.ErrorContains(t, err, "not a AWS4-HMAC-SHA256")
	})

	t.Run("rejects Authorization header missing Credential field", func(t *testing.T) {
		req, err := http.NewRequest(http.MethodGet, "https://example.com/", nil)
		require.NoError(t, err)
		req.Header.Set("Authorization", "AWS4-HMAC-SHA256 SignedHeaders=host, Signature=abc")
		_, err = parseInboundScope(req)
		require.ErrorContains(t, err, "missing Credential field in Authorization header")
	})

	t.Run("rejects malformed credential scope", func(t *testing.T) {
		req, err := http.NewRequest(http.MethodGet, "https://example.com/", nil)
		require.NoError(t, err)
		req.Header.Set("Authorization", "AWS4-HMAC-SHA256 Credential=AKIA/foo/bar, SignedHeaders=host, Signature=abc")
		_, err = parseInboundScope(req)
		require.ErrorContains(t, err, "expected 5 path segments")
	})

	t.Run("rejects wrong terminator", func(t *testing.T) {
		req, err := http.NewRequest(http.MethodGet, "https://example.com/", nil)
		require.NoError(t, err)
		req.Header.Set("Authorization", "AWS4-HMAC-SHA256 Credential=AKIA/20250102/us-east-1/bedrock/not_aws4, SignedHeaders=host, Signature=abc")
		_, err = parseInboundScope(req)
		require.ErrorContains(t, err, "aws4_request terminator")
	})

	t.Run("rejects empty region or service", func(t *testing.T) {
		req, err := http.NewRequest(http.MethodGet, "https://example.com/", nil)
		require.NoError(t, err)
		req.Header.Set("Authorization", "AWS4-HMAC-SHA256 Credential=AKIA/20250102//bedrock/aws4_request, SignedHeaders=host, Signature=abc")
		_, err = parseInboundScope(req)
		require.ErrorContains(t, err, "empty region or service")
	})
}

func TestTransformRequestURIPathEscaping(t *testing.T) {
	creds := aws.Credentials{AccessKeyID: "AKIAEXAMPLE", SecretAccessKey: "example-secret"}
	a := buildTransformWith(t, minimalYAML, mapBuilder(map[string]secrets.Source{
		"AWS_ACCESS_KEY_ID":     &staticSource{name: "access", value: creds.AccessKeyID},
		"AWS_SECRET_ACCESS_KEY": &staticSource{name: "secret", value: creds.SecretAccessKey},
	}))
	when := time.Date(2025, 1, 2, 3, 4, 5, 0, time.UTC)
	a.now = func() time.Time { return when }
	cases := []struct {
		name, path string
	}{
		{"plain", "images/hero.png"},
		{"at2x", "images/hero%402x.png"},
		{"space", "images/hero%20large.png"},
		{"unicode", "images/%E6%97%A5%E6%9C%AC%E8%AA%9E.png"},
		{"percent", "images/100%25.png"},
		{"literal escape", "images/hero%25402x.png"},
		{"plus", "images/hero%2Blarge.png"},
		{"hash", "images/hero%23large.png"},
		{"question", "images/hero%3Flarge.png"},
		{"escaped slash", "images/a%2Fb.png"},
		{"repeated slash", "images//hero.png"},
		{"dot segments", "images/../hero.png"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			// Reuse the same transform across services to catch option leakage.
			for _, endpoint := range []struct {
				service, base string
			}{
				{"s3", "https://s3.us-east-1.amazonaws.com/bucket/"},
				{"bedrock", "https://bedrock-runtime.us-east-1.amazonaws.com/model/"},
				{"s3", "https://bucket.s3.us-east-1.amazonaws.com/"},
			} {
				for _, method := range []string{http.MethodPut, http.MethodHead, http.MethodGet} {
					t.Run(endpoint.base+method, func(t *testing.T) {
						rawURL := endpoint.base + tc.path + "?prefix=hello%20world%2B%25&x=1"
						req := signedRequest(t, method, rawURL, "us-east-1", endpoint.service, nil, 1<<20)
						expected, err := http.NewRequest(method, rawURL, nil)
						require.NoError(t, err)
						expected.Header.Set("X-Amz-Content-Sha256", emptyPayloadSHA256)
						require.NoError(t, v4.NewSigner().SignHTTP(context.Background(), creds, expected,
							emptyPayloadSHA256, endpoint.service, "us-east-1", when, func(o *v4.SignerOptions) {
								o.DisableURIPathEscaping = endpoint.service == "s3"
							}))
						res, err := a.TransformRequest(context.Background(), newContext(), req)
						require.NoError(t, err)
						require.Equal(t, transform.ActionContinue, res.Action)
						require.Equal(t, rawURL, req.URL.String(), "signing must preserve object paths and queries")
						require.Equal(t, expected.Header.Get("Authorization"), req.Header.Get("Authorization"))
					})
				}
			}
		})
	}
}

func TestTransformRequest(t *testing.T) {
	srcs := map[string]secrets.Source{
		"AWS_ACCESS_KEY_ID":     &staticSource{name: "access", value: "AKIAEXAMPLE"},
		"AWS_SECRET_ACCESS_KEY": &staticSource{name: "secret", value: "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"},
	}

	t.Run("re-signs request using scope from inbound signature", func(t *testing.T) {
		a := buildTransformWith(t, minimalYAML, mapBuilder(srcs))
		a.now = func() time.Time { return time.Date(2025, 1, 2, 3, 4, 5, 0, time.UTC) }

		req := signedRequest(t, http.MethodPost, "https://bedrock-runtime.us-east-1.amazonaws.com/model/foo/invoke", "us-east-1", "bedrock", []byte(`{"x":1}`), 1<<20)
		res, err := a.TransformRequest(context.Background(), newContext(), req)
		require.NoError(t, err)
		require.Equal(t, transform.ActionContinue, res.Action)

		auth := req.Header.Get("Authorization")
		require.True(t, strings.HasPrefix(auth, "AWS4-HMAC-SHA256 "), "Authorization header = %q", auth)
		require.Contains(t, auth, "Credential=AKIAEXAMPLE/20250102/us-east-1/bedrock/aws4_request")
		require.Equal(t, "20250102T030405Z", req.Header.Get("X-Amz-Date"))
		require.Empty(t, req.Header.Get("X-Amz-Security-Token"))

		// Body must remain readable downstream.
		got, err := io.ReadAll(req.Body)
		require.NoError(t, err)
		require.Equal(t, []byte(`{"x":1}`), got)
	})

	t.Run("picks up service from any inbound signature, no per-service config", func(t *testing.T) {
		a := buildTransformWith(t, minimalYAML, mapBuilder(srcs))
		a.now = func() time.Time { return time.Date(2025, 1, 2, 0, 0, 0, 0, time.UTC) }

		// Same proxy, different service: client signed for s3 in eu-west-1.
		req := signedRequest(t, http.MethodGet, "https://bucket.s3.eu-west-1.amazonaws.com/key", "eu-west-1", "s3", nil, 1<<20)
		_, err := a.TransformRequest(context.Background(), newContext(), req)
		require.NoError(t, err)
		require.Contains(t, req.Header.Get("Authorization"), "/eu-west-1/s3/aws4_request")
	})

	t.Run("workload_identity provider session token populates security-token header", func(t *testing.T) {
		stub := &stubCredsProvider{creds: aws.Credentials{
			AccessKeyID:     "ASIAEXAMPLE",
			SecretAccessKey: "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
			SessionToken:    "IQoJb3JpZ2luX2VjE...",
		}}
		a := buildTransformWithBoth(t, `
credentials_provider:
  type: workload_identity
rules:
  - host: "*.amazonaws.com"
`, mapBuilder(srcs), stubCredBuilder(stub))

		req := signedRequest(t, http.MethodGet, "https://bucket.s3.us-east-1.amazonaws.com/key", "us-east-1", "s3", nil, 1<<20)
		_, err := a.TransformRequest(context.Background(), newContext(), req)
		require.NoError(t, err)
		require.Equal(t, "IQoJb3JpZ2luX2VjE...", req.Header.Get("X-Amz-Security-Token"))
		require.Contains(t, req.Header.Get("Authorization"), "ASIAEXAMPLE")
		require.Equal(t, int64(1), stub.calls.Load())
	})

	t.Run("placeholder signature is stripped before re-signing", func(t *testing.T) {
		a := buildTransformWith(t, minimalYAML, mapBuilder(srcs))
		req := signedRequest(t, http.MethodPost, "https://bedrock-runtime.us-east-1.amazonaws.com/x", "us-east-1", "bedrock", []byte("{}"), 1<<20)
		placeholderAuth := req.Header.Get("Authorization")
		require.Contains(t, placeholderAuth, "AKIAIOSFODNN7EXAMPLE", "test sanity check: inbound used placeholder creds")

		_, err := a.TransformRequest(context.Background(), newContext(), req)
		require.NoError(t, err)

		// The placeholder access key must not appear in the outbound signature.
		newAuth := req.Header.Get("Authorization")
		require.NotEqual(t, placeholderAuth, newAuth)
		require.NotContains(t, newAuth, "AKIAIOSFODNN7EXAMPLE")
		require.Contains(t, newAuth, "AKIAEXAMPLE")
	})

	t.Run("rejects request with no inbound signature", func(t *testing.T) {
		a := buildTransformWith(t, minimalYAML, mapBuilder(srcs))
		// No Authorization header on this request.
		req, err := http.NewRequest(http.MethodGet, "https://bedrock-runtime.us-east-1.amazonaws.com/x", nil)
		require.NoError(t, err)
		req.Body = transform.NewBufferedBody(http.NoBody, 1<<20)

		res, err := a.TransformRequest(context.Background(), newContext(), req)
		require.NoError(t, err)
		require.Equal(t, transform.ActionReject, res.Action)
		require.Equal(t, http.StatusBadRequest, res.Response.StatusCode)
	})

	t.Run("lets a CONNECT through even for a matched host (signs the post-MITM request)", func(t *testing.T) {
		a := buildTransformWith(t, minimalYAML, mapBuilder(srcs))
		// The proxy replays transforms against a synthetic CONNECT to make
		// tunnel-level policy decisions before MITM. A CONNECT carries no SigV4
		// signature, so aws_auth must not reject it — the signed request only
		// appears after the tunnel is established and TLS is terminated.
		req, err := http.NewRequest(http.MethodConnect, "https://bedrock-runtime.us-east-1.amazonaws.com:443", nil)
		require.NoError(t, err)

		res, err := a.TransformRequest(context.Background(), newContext(), req)
		require.NoError(t, err)
		require.Equal(t, transform.ActionContinue, res.Action)
		require.Empty(t, req.Header.Get("Authorization"))
	})

	t.Run("allowed_services gates which services this entry will sign for", func(t *testing.T) {
		a := buildTransformWith(t, `
access_key_id:     {type: env, var: AWS_ACCESS_KEY_ID}
secret_access_key: {type: env, var: AWS_SECRET_ACCESS_KEY}
allowed_services: ["bedrock"]
rules:
  - host: "*.amazonaws.com"
`, mapBuilder(srcs))

		// bedrock is allowed.
		req := signedRequest(t, http.MethodPost, "https://bedrock-runtime.us-east-1.amazonaws.com/x", "us-east-1", "bedrock", []byte("{}"), 1<<20)
		res, err := a.TransformRequest(context.Background(), newContext(), req)
		require.NoError(t, err)
		require.Equal(t, transform.ActionContinue, res.Action)

		// s3 is not.
		req2 := signedRequest(t, http.MethodGet, "https://bucket.s3.us-east-1.amazonaws.com/key", "us-east-1", "s3", nil, 1<<20)
		res, err = a.TransformRequest(context.Background(), newContext(), req2)
		require.NoError(t, err)
		require.Equal(t, transform.ActionReject, res.Action)
		require.Equal(t, http.StatusForbidden, res.Response.StatusCode)
	})

	t.Run("allowed_regions gates which regions this entry will sign for", func(t *testing.T) {
		a := buildTransformWith(t, `
access_key_id:     {type: env, var: AWS_ACCESS_KEY_ID}
secret_access_key: {type: env, var: AWS_SECRET_ACCESS_KEY}
allowed_regions: ["us-east-1"]
rules:
  - host: "*.amazonaws.com"
`, mapBuilder(srcs))

		req := signedRequest(t, http.MethodPost, "https://bedrock-runtime.eu-west-1.amazonaws.com/x", "eu-west-1", "bedrock", []byte("{}"), 1<<20)
		res, err := a.TransformRequest(context.Background(), newContext(), req)
		require.NoError(t, err)
		require.Equal(t, transform.ActionReject, res.Action)
		require.Equal(t, http.StatusForbidden, res.Response.StatusCode)
	})

	t.Run("rule miss leaves request untouched", func(t *testing.T) {
		a := buildTransformWith(t, minimalYAML, mapBuilder(srcs))
		req, err := http.NewRequest(http.MethodGet, "https://other.example.com/v1/foo", nil)
		require.NoError(t, err)
		req.Body = transform.NewBufferedBody(http.NoBody, 1<<20)

		res, err := a.TransformRequest(context.Background(), newContext(), req)
		require.NoError(t, err)
		require.Equal(t, transform.ActionContinue, res.Action)
		require.Empty(t, req.Header.Get("Authorization"))
	})

	t.Run("unsigned payload skips body buffering", func(t *testing.T) {
		var captured string
		a := buildTransformWith(t, `
access_key_id:     {type: env, var: AWS_ACCESS_KEY_ID}
secret_access_key: {type: env, var: AWS_SECRET_ACCESS_KEY}
unsigned_payload: true
rules:
  - host: "*.amazonaws.com"
`, mapBuilder(srcs))
		a.sign = func(ctx context.Context, creds aws.Credentials, req *http.Request, payloadHash, service, region string, _ time.Time) error {
			captured = payloadHash
			req.Header.Set("Authorization", "stub")
			req.Header.Set("X-Amz-Date", "stub")
			return nil
		}

		// Chunked body with an inbound SigV4 header.
		req, err := http.NewRequest(http.MethodPut, "https://bucket.s3.us-east-1.amazonaws.com/key", strings.NewReader("streamed chunk"))
		require.NoError(t, err)
		req.ContentLength = -1
		req.Body = transform.NewBufferedBody(io.NopCloser(strings.NewReader("streamed chunk")), 1<<20)
		req.Header.Set("Authorization", "AWS4-HMAC-SHA256 Credential=AKIA/20250102/us-east-1/s3/aws4_request, SignedHeaders=host, Signature=abc")

		_, err = a.TransformRequest(context.Background(), newContext(), req)
		require.NoError(t, err)
		require.Equal(t, "UNSIGNED-PAYLOAD", captured)
	})

	t.Run("chunked body rejected by default", func(t *testing.T) {
		a := buildTransformWith(t, minimalYAML, mapBuilder(srcs))
		req, err := http.NewRequest(http.MethodPost, "https://bedrock-runtime.us-east-1.amazonaws.com/x", strings.NewReader("body"))
		require.NoError(t, err)
		req.ContentLength = -1
		req.Body = transform.NewBufferedBody(io.NopCloser(strings.NewReader("body")), 1<<20)
		req.Header.Set("Authorization", "AWS4-HMAC-SHA256 Credential=AKIA/20250102/us-east-1/bedrock/aws4_request, SignedHeaders=host, Signature=abc")

		res, err := a.TransformRequest(context.Background(), newContext(), req)
		require.NoError(t, err)
		require.Equal(t, transform.ActionReject, res.Action)
		require.Equal(t, http.StatusBadRequest, res.Response.StatusCode)
	})

	t.Run("credential failure rejects the request", func(t *testing.T) {
		srcs := map[string]secrets.Source{
			"AWS_ACCESS_KEY_ID":     &staticSource{name: "access", err: fmt.Errorf("nope")},
			"AWS_SECRET_ACCESS_KEY": &staticSource{name: "secret", value: "shh"},
		}
		a := buildTransformWith(t, minimalYAML, mapBuilder(srcs))
		req := signedRequest(t, http.MethodPost, "https://bedrock-runtime.us-east-1.amazonaws.com/x", "us-east-1", "bedrock", []byte("{}"), 1<<20)
		res, err := a.TransformRequest(context.Background(), newContext(), req)
		require.NoError(t, err)
		require.Equal(t, transform.ActionReject, res.Action)
		require.Equal(t, http.StatusBadGateway, res.Response.StatusCode)
	})
}

func TestTransformRequest_BodyLimit(t *testing.T) {
	const limit = 10
	srcs := map[string]secrets.Source{
		"AWS_ACCESS_KEY_ID":     &staticSource{name: "access", value: "AKIAEXAMPLE"},
		"AWS_SECRET_ACCESS_KEY": &staticSource{name: "secret", value: "shh"},
	}
	cases := []struct {
		name        string
		body        string
		replacement string // what an earlier transform left as the visible body
		readErr     error  // what an earlier transform got after body and ignored
		chunked     bool
		denyChunked bool
		wantStatus  int // 0 when the request is signed
		wantReason  string
	}{
		{name: "chunked under the limit", body: "012345678", chunked: true},
		{name: "chunked at the limit", body: "0123456789", chunked: true},
		{name: "chunked over the limit", body: "0123456789abcdef", chunked: true, wantStatus: http.StatusRequestEntityTooLarge, wantReason: "body_truncated"},
		{name: "chunked over the limit, chunked not allowed", body: "0123456789abcdef", chunked: true, denyChunked: true, wantStatus: http.StatusBadRequest, wantReason: "chunked_body_not_allowed"},
		{name: "content length at the limit", body: "0123456789"},
		{name: "content length over the limit", body: "0123456789a", wantStatus: http.StatusRequestEntityTooLarge, wantReason: "body_truncated"},
		{name: "content length over the limit, prefix grown to that length", body: "0123456789a", replacement: "ABCDEFGHIJK", wantStatus: http.StatusRequestEntityTooLarge, wantReason: "body_truncated"},
		{name: "content length under the limit, body made shorter", body: "012345678", replacement: "ABC"},
		{name: "chunked, read error ignored earlier", body: "01234", chunked: true, readErr: io.ErrUnexpectedEOF, wantStatus: http.StatusBadRequest, wantReason: "body_read_failed"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			a := buildTransformWith(t, minimalYAML+fmt.Sprintf("allow_chunked_body: %t\n", !tc.denyChunked), mapBuilder(srcs))
			var signedHash string
			a.sign = func(_ context.Context, _ aws.Credentials, _ *http.Request, payloadHash, _, _ string, _ time.Time) error {
				signedHash = payloadHash
				return nil
			}
			req := signedRequest(t, http.MethodPut, "https://bucket.s3.us-east-1.amazonaws.com/key", "us-east-1", "s3", []byte(tc.body), limit)
			if tc.chunked {
				req.ContentLength = -1
			}
			if tc.readErr != nil {
				req.Body = transform.NewBufferedBody(io.NopCloser(io.MultiReader(strings.NewReader(tc.body), iotest.ErrReader(tc.readErr))), limit)
				_, err := io.ReadAll(req.Body)
				require.ErrorIs(t, err, tc.readErr)
			}
			if tc.replacement != "" {
				_, err := io.ReadAll(req.Body)
				require.NoError(t, err)
				transform.RequireBufferedBody(req.Body).ReplaceBuffered([]byte(tc.replacement))
			}

			tctx := newContext()
			res, err := a.TransformRequest(context.Background(), tctx, req)
			require.NoError(t, err)
			if tc.wantStatus != 0 {
				require.Equal(t, transform.ActionReject, res.Action)
				require.Equal(t, tc.wantStatus, res.Response.StatusCode)
				require.Equal(t, tc.wantReason, tctx.DrainAnnotations()["rejected"])
				require.Empty(t, signedHash, "must not sign a truncated body")
				return
			}
			require.Equal(t, transform.ActionContinue, res.Action)
			want := tc.body
			if tc.replacement != "" {
				want = tc.replacement
			}
			require.Equal(t, sha256Hex([]byte(want)), signedHash)
			forwarded, err := io.ReadAll(transform.RequireBufferedBody(req.Body).StreamingReader())
			require.NoError(t, err)
			require.Equal(t, want, string(forwarded))
		})
	}
}

func sha256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func TestHopByHopHeadersAreNotSigned(t *testing.T) {
	srcs := map[string]secrets.Source{
		"AWS_ACCESS_KEY_ID":     &staticSource{name: "access", value: "AKIAEXAMPLE"},
		"AWS_SECRET_ACCESS_KEY": &staticSource{name: "secret", value: "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"},
	}
	cases := []struct {
		name    string
		headers map[string]string
		gone    []string
		kept    []string
	}{
		{
			name:    "connection close, as python's urllib sends it",
			headers: map[string]string{"Connection": "close"},
			gone:    []string{"connection"},
		},
		{
			name:    "headers the connection header names",
			headers: map[string]string{"Connection": "keep-alive, X-Hop", "Keep-Alive": "timeout=5", "X-Hop": "1"},
			gone:    []string{"connection", "keep-alive", "x-hop"},
		},
		{
			name:    "end-to-end headers stay signed",
			headers: map[string]string{"Connection": "close", "X-Amz-Meta-Note": "kept", "Content-Type": "text/plain"},
			gone:    []string{"connection"},
			kept:    []string{"x-amz-meta-note", "content-type"},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			a := buildTransformWith(t, minimalYAML, mapBuilder(srcs))
			req := signedRequest(t, http.MethodPut, "https://bucket.s3.us-east-1.amazonaws.com/key", "us-east-1", "s3", []byte("x"), 1<<20)
			for k, v := range tc.headers {
				req.Header.Set(k, v)
			}
			res, err := a.TransformRequest(context.Background(), newContext(), req)
			require.NoError(t, err)
			require.Equal(t, transform.ActionContinue, res.Action)

			auth := req.Header.Get("Authorization")
			i := strings.Index(auth, "SignedHeaders=")
			require.GreaterOrEqual(t, i, 0, "Authorization header = %q", auth)
			signed := strings.Split(strings.SplitN(auth[i+len("SignedHeaders="):], ",", 2)[0], ";")
			for _, h := range tc.gone {
				require.Empty(t, req.Header.Get(h), "%s must not be forwarded", h)
				require.NotContains(t, signed, h, "%s must not be signed", h)
			}
			for _, h := range tc.kept {
				require.Contains(t, signed, h)
			}
		})
	}
}

func TestStaticSessionToken(t *testing.T) {
	const cfg = `
access_key_id:     {type: env, var: AK}
secret_access_key: {type: env, var: SK}
session_token:     {type: env, var: ST}
rules:
  - host: "*.amazonaws.com"
`
	signingTime := time.Date(2025, 1, 2, 3, 4, 5, 0, time.UTC)

	t.Run("signs with the session token and sets X-Amz-Security-Token", func(t *testing.T) {
		srcs := map[string]secrets.Source{
			"AK": &staticSource{name: "ak", value: "ASIAEXAMPLE"},
			"SK": &staticSource{name: "sk", value: "secret-example"},
			"ST": &staticSource{name: "st", value: "token-example"},
		}
		a := buildTransformWith(t, cfg, mapBuilder(srcs))
		a.now = func() time.Time { return signingTime }

		req := signedRequest(t, http.MethodGet, "https://ec2.ap-southeast-1.amazonaws.com/?Action=DescribeInstances&Version=2016-11-15", "ap-southeast-1", "ec2", nil, 1<<20)
		tctx := newContext()
		res, err := a.TransformRequest(context.Background(), tctx, req)
		require.NoError(t, err)
		require.Equal(t, transform.ActionContinue, res.Action)
		require.Equal(t, "token-example", req.Header.Get("X-Amz-Security-Token"))
		require.Contains(t, req.Header.Get("Authorization"), "Credential=ASIAEXAMPLE/20250102/ap-southeast-1/ec2/aws4_request")
		require.Contains(t, req.Header.Get("Authorization"), "x-amz-security-token")
		require.Contains(t, tctx.DrainAnnotations()["injected"], "header:X-Amz-Security-Token")

		// The signature must match what the SDK computes for these credentials.
		want := req.Clone(context.Background())
		stripInboundSignatureHeaders(want)
		want.Header.Set("X-Amz-Content-Sha256", emptyPayloadSHA256)
		require.NoError(t, v4.NewSigner().SignHTTP(context.Background(), aws.Credentials{
			AccessKeyID: "ASIAEXAMPLE", SecretAccessKey: "secret-example", SessionToken: "token-example",
		}, want, emptyPayloadSHA256, "ec2", "ap-southeast-1", signingTime))
		require.Equal(t, want.Header.Get("Authorization"), req.Header.Get("Authorization"))
	})

	t.Run("session token failure rejects the request", func(t *testing.T) {
		srcs := map[string]secrets.Source{
			"AK": &staticSource{name: "ak", value: "ASIAEXAMPLE"},
			"SK": &staticSource{name: "sk", value: "secret-example"},
			"ST": &staticSource{name: "st", err: fmt.Errorf("file missing")},
		}
		a := buildTransformWith(t, cfg, mapBuilder(srcs))
		req := signedRequest(t, http.MethodGet, "https://sts.amazonaws.com/", "us-east-1", "sts", nil, 1<<20)
		res, err := a.TransformRequest(context.Background(), newContext(), req)
		require.NoError(t, err)
		require.Equal(t, transform.ActionReject, res.Action)
		require.Equal(t, http.StatusBadGateway, res.Response.StatusCode)
	})

	t.Run("empty session token rejects the request", func(t *testing.T) {
		srcs := map[string]secrets.Source{
			"AK": &staticSource{name: "ak", value: "ASIAEXAMPLE"},
			"SK": &staticSource{name: "sk", value: "secret-example"},
			"ST": &staticSource{name: "st", value: ""},
		}
		a := buildTransformWith(t, cfg, mapBuilder(srcs))
		req := signedRequest(t, http.MethodGet, "https://sts.amazonaws.com/", "us-east-1", "sts", nil, 1<<20)
		res, err := a.TransformRequest(context.Background(), newContext(), req)
		require.NoError(t, err)
		require.Equal(t, transform.ActionReject, res.Action)
		require.Equal(t, http.StatusBadGateway, res.Response.StatusCode)
	})

	t.Run("session_token alone is a config error", func(t *testing.T) {
		var c config
		node := yamlFromString(t, `
session_token: {type: env, var: ST}
rules:
  - host: "*.amazonaws.com"
`)
		require.NoError(t, node.Decode(&c))
		_, err := newFromConfig(c, slog.Default(), mapBuilder(nil), errCredBuilder)
		require.ErrorContains(t, err, "access_key_id is required")
	})

	t.Run("session_token with credentials_provider is a config error", func(t *testing.T) {
		var c config
		node := yamlFromString(t, `
session_token: {type: env, var: ST}
credentials_provider: {type: workload_identity}
rules:
  - host: "*.amazonaws.com"
`)
		require.NoError(t, node.Decode(&c))
		_, err := newFromConfig(c, slog.Default(), mapBuilder(nil), errCredBuilder)
		require.ErrorContains(t, err, "not both")
	})
}

func TestAccountsAndInboundAccessKeyID(t *testing.T) {
	srcs := map[string]secrets.Source{
		"AK_A":       &staticSource{name: "ak-a", value: "AKIAACCOUNTA"},
		"SK_A":       &staticSource{name: "sk-a", value: "secret-a"},
		"AK_B":       &staticSource{name: "ak-b", value: "AKIAACCOUNTB"},
		"SK_B":       &staticSource{name: "sk-b", value: "secret-b"},
		"ST_B":       &staticSource{name: "st-b", value: "token-b"},
		"AK_DEFAULT": &staticSource{name: "ak-def", value: "AKIADEFAULT"},
		"SK_DEFAULT": &staticSource{name: "sk-def", value: "secret-def"},
	}
	const route53URL = "https://route53.amazonaws.com/2013-04-01/hostedzone"

	t.Run("selects account by inbound_access_key_id and rejects unknown keys fail-closed", func(t *testing.T) {
		a := buildTransformWith(t, `
accounts:
  - inbound_access_key_id: PLACEHOLDERA
    access_key_id:     {type: env, var: AK_A}
    secret_access_key: {type: env, var: SK_A}
    allowed_regions:   ["eu-west-1"]
    allowed_services:  ["s3"]
    rules:
      - host: "*.amazonaws.com"
  - inbound_access_key_id: PLACEHOLDERB
    access_key_id:     {type: env, var: AK_B}
    secret_access_key: {type: env, var: SK_B}
    session_token:     {type: env, var: ST_B}
    allowed_regions:   ["us-east-1"]
    allowed_services:  ["route53"]
    rules:
      - host: "*.amazonaws.com"
`, mapBuilder(srcs))

		// Key B routes to account B and respects B's gates, not A's.
		reqB := signedRequestWithKey(t, "PLACEHOLDERB", http.MethodGet, route53URL, "us-east-1", "route53", nil, 1<<20)
		tctxB := newContext()
		res, err := a.TransformRequest(context.Background(), tctxB, reqB)
		require.NoError(t, err)
		require.Equal(t, transform.ActionContinue, res.Action)
		require.Contains(t, reqB.Header.Get("Authorization"), "Credential=AKIAACCOUNTB/")
		require.Equal(t, "token-b", reqB.Header.Get("X-Amz-Security-Token"))
		require.Equal(t, "PLACEHOLDERB", tctxB.DrainAnnotations()["inbound_access_key_id"])

		// Key A enforces A's allowed_regions/allowed_services.
		reqADenied := signedRequestWithKey(t, "PLACEHOLDERA", http.MethodGet, route53URL, "us-east-1", "route53", nil, 1<<20)
		res, err = a.TransformRequest(context.Background(), newContext(), reqADenied)
		require.NoError(t, err)
		require.Equal(t, transform.ActionReject, res.Action)
		require.Equal(t, http.StatusForbidden, res.Response.StatusCode)

		// Unknown key is rejected fail-closed with 403.
		reqUnknown := signedRequestWithKey(t, "SOMEOTHERKEY", http.MethodGet, route53URL, "us-east-1", "route53", nil, 1<<20)
		tctx := newContext()
		res, err = a.TransformRequest(context.Background(), tctx, reqUnknown)
		require.NoError(t, err)
		require.Equal(t, transform.ActionReject, res.Action)
		require.Equal(t, http.StatusForbidden, res.Response.StatusCode)
		require.Equal(t, "unknown_access_key_id", tctx.DrainAnnotations()["rejected"])

		// Non-matching host continues untouched.
		reqOtherHost := signedRequestWithKey(t, "SOMEOTHERKEY", http.MethodGet, "https://example.com/", "us-east-1", "s3", nil, 1<<20)
		res, err = a.TransformRequest(context.Background(), newContext(), reqOtherHost)
		require.NoError(t, err)
		require.Equal(t, transform.ActionContinue, res.Action)
	})

	t.Run("keyed account wins over unscoped default regardless of order", func(t *testing.T) {
		a := buildTransformWith(t, `
accounts:
  - access_key_id:     {type: env, var: AK_DEFAULT}
    secret_access_key: {type: env, var: SK_DEFAULT}
    rules:
      - host: "*.amazonaws.com"
  - inbound_access_key_id: PLACEHOLDERA
    access_key_id:     {type: env, var: AK_A}
    secret_access_key: {type: env, var: SK_A}
    rules:
      - host: "*.amazonaws.com"
`, mapBuilder(srcs))

		// Keyed account wins even though default is listed first.
		reqA := signedRequestWithKey(t, "PLACEHOLDERA", http.MethodGet, route53URL, "us-east-1", "route53", nil, 1<<20)
		res, err := a.TransformRequest(context.Background(), newContext(), reqA)
		require.NoError(t, err)
		require.Equal(t, transform.ActionContinue, res.Action)
		require.Contains(t, reqA.Header.Get("Authorization"), "Credential=AKIAACCOUNTA/")

		// Unlisted key falls back to the unscoped default.
		reqOther := signedRequestWithKey(t, "ANYKEY", http.MethodGet, route53URL, "us-east-1", "route53", nil, 1<<20)
		res, err = a.TransformRequest(context.Background(), newContext(), reqOther)
		require.NoError(t, err)
		require.Equal(t, transform.ActionContinue, res.Action)
		require.Contains(t, reqOther.Header.Get("Authorization"), "Credential=AKIADEFAULT/")
	})

	t.Run("disjoint hosts can each have their own unscoped account", func(t *testing.T) {
		a := buildTransformWith(t, `
accounts:
  - access_key_id:     {type: env, var: AK_A}
    secret_access_key: {type: env, var: SK_A}
    rules:
      - host: "*.amazonaws.com"
  - access_key_id:     {type: env, var: AK_B}
    secret_access_key: {type: env, var: SK_B}
    rules:
      - host: "*.r2.cloudflarestorage.com"
`, mapBuilder(srcs))

		reqAWS := signedRequestWithKey(t, "ANY", http.MethodGet, route53URL, "us-east-1", "route53", nil, 1<<20)
		res, err := a.TransformRequest(context.Background(), newContext(), reqAWS)
		require.NoError(t, err)
		require.Equal(t, transform.ActionContinue, res.Action)
		require.Contains(t, reqAWS.Header.Get("Authorization"), "Credential=AKIAACCOUNTA/")

		reqR2 := signedRequestWithKey(t, "ANY", http.MethodGet, "https://acct.r2.cloudflarestorage.com/bucket/k", "auto", "s3", nil, 1<<20)
		res, err = a.TransformRequest(context.Background(), newContext(), reqR2)
		require.NoError(t, err)
		require.Equal(t, transform.ActionContinue, res.Action)
		require.Contains(t, reqR2.Header.Get("Authorization"), "Credential=AKIAACCOUNTB/")
	})

	t.Run("presigned URL selects matching key and rejects unknown key", func(t *testing.T) {
		a := buildTransformWith(t, `
accounts:
  - inbound_access_key_id: PLACEHOLDERA
    access_key_id:     {type: env, var: AK_A}
    secret_access_key: {type: env, var: SK_A}
    rules:
      - host: "*.amazonaws.com"
`, mapBuilder(srcs))

		presigned := func(key string) *http.Request {
			rawURL := "https://bucket.s3.us-east-1.amazonaws.com/k?versionId=v1" +
				"&X-Amz-Algorithm=AWS4-HMAC-SHA256" +
				"&X-Amz-Credential=" + key + "%2F20250102%2Fus-east-1%2Fs3%2Faws4_request" +
				"&X-Amz-Date=20250102T000000Z" +
				"&X-Amz-Expires=300" +
				"&X-Amz-SignedHeaders=host" +
				"&X-Amz-Security-Token=placeholder-token" +
				"&X-Amz-Signature=abc"
			req, err := http.NewRequest(http.MethodGet, rawURL, nil)
			require.NoError(t, err)
			req.Body = transform.NewBufferedBody(http.NoBody, 1<<20)
			return req
		}

		reqOK := presigned("PLACEHOLDERA")
		res, err := a.TransformRequest(context.Background(), newContext(), reqOK)
		require.NoError(t, err)
		require.Equal(t, transform.ActionContinue, res.Action)
		require.Contains(t, reqOK.Header.Get("Authorization"), "Credential=AKIAACCOUNTA/")
		require.Equal(t, "versionId=v1", reqOK.URL.RawQuery)

		reqBad := presigned("PLACEHOLDERB")
		res, err = a.TransformRequest(context.Background(), newContext(), reqBad)
		require.NoError(t, err)
		require.Equal(t, transform.ActionReject, res.Action)
		require.Equal(t, http.StatusForbidden, res.Response.StatusCode)
	})

	t.Run("decodes JSON config payload as delivered by control plane", func(t *testing.T) {
		a := buildTransformWith(t, `{"accounts":[
			{"inbound_access_key_id":"PLACEHOLDERA","access_key_id":{"type":"env","var":"AK_A"},"secret_access_key":{"type":"env","var":"SK_A"},"rules":[{"host":"*.amazonaws.com"}]},
			{"inbound_access_key_id":"PLACEHOLDERB","access_key_id":{"type":"env","var":"AK_B"},"secret_access_key":{"type":"env","var":"SK_B"},"rules":[{"host":"*.amazonaws.com"}]}
		]}`, mapBuilder(srcs))
		require.Len(t, a.accounts, 2)

		req := signedRequestWithKey(t, "PLACEHOLDERB", http.MethodGet, route53URL, "us-east-1", "route53", nil, 1<<20)
		res, err := a.TransformRequest(context.Background(), newContext(), req)
		require.NoError(t, err)
		require.Equal(t, transform.ActionContinue, res.Action)
		require.Contains(t, req.Header.Get("Authorization"), "Credential=AKIAACCOUNTB/")
	})

	t.Run("config validation errors", func(t *testing.T) {
		cases := []struct {
			name    string
			yaml    string
			wantErr string
		}{
			{
				name: "mixing accounts and top-level fields",
				yaml: `
access_key_id:     {type: env, var: AK_A}
secret_access_key: {type: env, var: SK_A}
rules:
  - host: "*.amazonaws.com"
accounts:
  - access_key_id:     {type: env, var: AK_B}
    secret_access_key: {type: env, var: SK_B}
    rules:
      - host: "*.amazonaws.com"
`,
				wantErr: "set either accounts or top-level account fields, not both",
			},
			{
				name: "duplicate inbound_access_key_id",
				yaml: `
accounts:
  - inbound_access_key_id: SAME
    access_key_id:     {type: env, var: AK_A}
    secret_access_key: {type: env, var: SK_A}
    rules:
      - host: "*.amazonaws.com"
  - inbound_access_key_id: SAME
    access_key_id:     {type: env, var: AK_B}
    secret_access_key: {type: env, var: SK_B}
    rules:
      - host: "*.amazonaws.com"
`,
				wantErr: "duplicate inbound_access_key_id",
			},
			{
				name: "invalid character in inbound_access_key_id",
				yaml: `
access_key_id:     {type: env, var: AK_A}
secret_access_key: {type: env, var: SK_A}
inbound_access_key_id: "a/b"
rules:
  - host: "*.amazonaws.com"
`,
				wantErr: "inbound_access_key_id",
			},
			{
				name: "space in inbound_access_key_id",
				yaml: `
access_key_id:     {type: env, var: AK_A}
secret_access_key: {type: env, var: SK_A}
inbound_access_key_id: "a b"
rules:
  - host: "*.amazonaws.com"
`,
				wantErr: "inbound_access_key_id",
			},
			{
				name: "comma in inbound_access_key_id",
				yaml: `
access_key_id:     {type: env, var: AK_A}
secret_access_key: {type: env, var: SK_A}
inbound_access_key_id: "a,b"
rules:
  - host: "*.amazonaws.com"
`,
				wantErr: "inbound_access_key_id",
			},
			{
				name: "equals in inbound_access_key_id",
				yaml: `
access_key_id:     {type: env, var: AK_A}
secret_access_key: {type: env, var: SK_A}
inbound_access_key_id: "a=b"
rules:
  - host: "*.amazonaws.com"
`,
				wantErr: "inbound_access_key_id",
			},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				var c config
				node := yamlFromString(t, tc.yaml)
				require.NoError(t, node.Decode(&c))
				_, err := newFromConfig(c, slog.Default(), mapBuilder(srcs), errCredBuilder)
				require.ErrorContains(t, err, tc.wantErr)
			})
		}
	})
}

func TestParseInboundScopeAccessKeyID(t *testing.T) {
	req, err := http.NewRequest(http.MethodGet, "https://example.com/", nil)
	require.NoError(t, err)
	req.Header.Set("Authorization", "AWS4-HMAC-SHA256 Credential=PLACEHOLDER/20250102/us-east-1/ec2/aws4_request, SignedHeaders=host, Signature=abc")
	scope, err := parseInboundScope(req)
	require.NoError(t, err)
	require.Equal(t, "PLACEHOLDER", scope.accessKeyID)
}
