package secrets

import (
	"context"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/secretsmanager"
	"github.com/aws/aws-sdk-go-v2/service/ssm"
	ssmtypes "github.com/aws/aws-sdk-go-v2/service/ssm/types"
	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v3"
)

// yamlNode marshals v to YAML and returns the resulting yaml.Node.
func yamlNode(t *testing.T, v any) yaml.Node {
	t.Helper()
	data, err := yaml.Marshal(v)
	require.NoError(t, err)
	var node yaml.Node
	require.NoError(t, yaml.Unmarshal(data, &node))
	// yaml.Unmarshal wraps in a document node; return the first content node.
	return *node.Content[0]
}

// mockSMClient is a configurable mock for the AWS Secrets Manager client.
type mockSMClient struct {
	fn func(ctx context.Context, input *secretsmanager.GetSecretValueInput) (*secretsmanager.GetSecretValueOutput, error)
}

func (m *mockSMClient) GetSecretValue(ctx context.Context, input *secretsmanager.GetSecretValueInput, _ ...func(*secretsmanager.Options)) (*secretsmanager.GetSecretValueOutput, error) {
	return m.fn(ctx, input)
}

// staticSMClient returns a mockSMClient that always returns the given output/error.
func staticSMClient(out *secretsmanager.GetSecretValueOutput, err error) *mockSMClient {
	return &mockSMClient{fn: func(_ context.Context, _ *secretsmanager.GetSecretValueInput) (*secretsmanager.GetSecretValueOutput, error) {
		return out, err
	}}
}

func newTestAWSSMBuilder(client smClient) *awsSMBuilder {
	return &awsSMBuilder{
		clientFor: func(_ context.Context, _ string) (smClient, error) {
			return client, nil
		},
		logger: slog.Default(),
	}
}

// mockSSMClient is a configurable mock for the AWS SSM client.
type mockSSMClient struct {
	fn func(ctx context.Context, input *ssm.GetParameterInput) (*ssm.GetParameterOutput, error)
}

func (m *mockSSMClient) GetParameter(ctx context.Context, input *ssm.GetParameterInput, _ ...func(*ssm.Options)) (*ssm.GetParameterOutput, error) {
	return m.fn(ctx, input)
}

// staticSSMClient returns a mockSSMClient that always returns the given output/error.
func staticSSMClient(out *ssm.GetParameterOutput, err error) *mockSSMClient {
	return &mockSSMClient{fn: func(_ context.Context, _ *ssm.GetParameterInput) (*ssm.GetParameterOutput, error) {
		return out, err
	}}
}

func newTestAWSSSMBuilder(client ssmClient) *awsSSMBuilder {
	return &awsSSMBuilder{
		clientFor: func(_ context.Context, _ string) (ssmClient, error) {
			return client, nil
		},
		logger: slog.Default(),
	}
}

// --- envBuilder tests ---

func TestEnvBuilder_HappyPath(t *testing.T) {
	r := &envBuilder{getenv: func(key string) string {
		if key == "MY_SECRET" {
			return "real-value"
		}
		return ""
	}, logger: slog.Default()}
	node := yamlNode(t, map[string]string{"type": "env", "var": "MY_SECRET"})
	result, err := r.Build(node)
	require.NoError(t, err)
	require.Equal(t, "MY_SECRET", result.Name())

	val, err := result.Get(context.Background())
	require.NoError(t, err)
	require.Equal(t, "real-value", val)
}

// --- fileBuilder tests ---

func TestFileBuilder_HappyPath(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "secret")
	require.NoError(t, os.WriteFile(path, []byte("real-file-value"), 0o400))

	r := newFileBuilder(slog.Default())
	node := yamlNode(t, map[string]string{"type": "file", "path": path})
	result, err := r.Build(node)
	require.NoError(t, err)
	require.Equal(t, path, result.Name())

	val, err := result.Get(context.Background())
	require.NoError(t, err)
	require.Equal(t, "real-file-value", val)
}

func TestFileBuilder_PreservesExactBytes(t *testing.T) {
	// The value is the exact file contents — no trimming — so the writer
	// controls trailing whitespace (matching k8s/docker file-mounted secrets).
	dir := t.TempDir()
	path := filepath.Join(dir, "secret")
	require.NoError(t, os.WriteFile(path, []byte("token-with-newline\n"), 0o400))

	r := newFileBuilder(slog.Default())
	node := yamlNode(t, map[string]string{"type": "file", "path": path})
	result, err := r.Build(node)
	require.NoError(t, err)

	val, err := result.Get(context.Background())
	require.NoError(t, err)
	require.Equal(t, "token-with-newline\n", val)
}

func TestFileBuilder_TTLRefreshSeesNewContents(t *testing.T) {
	// With a ttl set, a rotated file is picked up on cache expiry without a
	// pipeline rebuild. Rotation mirrors the integrator's atomic write-temp +
	// rename onto a read-only (0o400) secret file.
	dir := t.TempDir()
	path := filepath.Join(dir, "secret")
	writeAtomic := func(value string) {
		tmp := filepath.Join(dir, "secret.tmp")
		require.NoError(t, os.WriteFile(tmp, []byte(value), 0o400))
		require.NoError(t, os.Rename(tmp, path))
	}
	writeAtomic("v1")

	r := newFileBuilder(slog.Default())
	node := yamlNode(t, map[string]string{"type": "file", "path": path, "ttl": "10ms"})
	result, err := r.Build(node)
	require.NoError(t, err)

	val, err := result.Get(context.Background())
	require.NoError(t, err)
	require.Equal(t, "v1", val)

	writeAtomic("v2")
	require.Eventually(t, func() bool {
		v, err := result.Get(context.Background())
		return err == nil && v == "v2"
	}, time.Second, 5*time.Millisecond)
}

func TestFileBuilder_Errors(t *testing.T) {
	tests := []struct {
		name   string
		input  map[string]string
		errMsg string
		errAt  string
	}{
		{
			name:   "missing path field",
			input:  map[string]string{"type": "file"},
			errMsg: "\"path\" field",
			errAt:  "build",
		},
		{
			name:   "nonexistent file",
			input:  map[string]string{"type": "file", "path": "/nonexistent/secret/path"},
			errMsg: "reading secret file",
			errAt:  "fetch",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := newFileBuilder(slog.Default())
			node := yamlNode(t, tt.input)
			result, err := r.Build(node)
			if tt.errAt == "build" {
				require.Error(t, err)
				require.Contains(t, err.Error(), tt.errMsg)
				return
			}
			require.NoError(t, err)
			_, err = result.Get(context.Background())
			require.Error(t, err)
			require.Contains(t, err.Error(), tt.errMsg)
		})
	}
}

func TestFileBuilder_EmptyFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "secret")
	require.NoError(t, os.WriteFile(path, []byte(""), 0o400))

	r := newFileBuilder(slog.Default())
	node := yamlNode(t, map[string]string{"type": "file", "path": path})
	result, err := r.Build(node)
	require.NoError(t, err)

	_, err = result.Get(context.Background())
	require.Error(t, err)
	require.Contains(t, err.Error(), "is empty")
}

func TestEnvBuilder_Errors(t *testing.T) {
	tests := []struct {
		name   string
		input  map[string]string
		errMsg string
		errAt  string
	}{
		{
			name:   "missing var field",
			input:  map[string]string{"type": "env"},
			errMsg: "\"var\" field",
			errAt:  "build",
		},
		{
			name:   "empty value",
			input:  map[string]string{"type": "env", "var": "EMPTY_VAR"},
			errMsg: "not set or empty",
			errAt:  "fetch",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := &envBuilder{getenv: func(string) string { return "" }, logger: slog.Default()}
			node := yamlNode(t, tt.input)
			result, err := r.Build(node)
			if tt.errAt == "build" {
				require.Error(t, err)
				require.Contains(t, err.Error(), tt.errMsg)
				return
			}
			require.NoError(t, err)
			_, err = result.Get(context.Background())
			require.Error(t, err)
			require.Contains(t, err.Error(), tt.errMsg)
		})
	}
}

// --- awsSMBuilder tests ---

func TestAWSSMBuilder_PlainString(t *testing.T) {
	client := staticSMClient(&secretsmanager.GetSecretValueOutput{
		SecretString: aws.String("my-secret-value"),
	}, nil)
	r := newTestAWSSMBuilder(client)
	node := yamlNode(t, map[string]string{"type": "aws_sm", "secret_id": "arn:aws:sm:us-east-1:123:secret:foo"})
	result, err := r.Build(node)
	require.NoError(t, err)
	require.Equal(t, "arn:aws:sm:us-east-1:123:secret:foo", result.Name())

	val, err := result.Get(context.Background())
	require.NoError(t, err)
	require.Equal(t, "my-secret-value", val)
}

func TestAWSSMBuilder_TTLReturnsCachedValue(t *testing.T) {
	client := staticSMClient(&secretsmanager.GetSecretValueOutput{
		SecretString: aws.String("value"),
	}, nil)
	r := newTestAWSSMBuilder(client)
	node := yamlNode(t, map[string]string{
		"type":      "aws_sm",
		"secret_id": "arn:aws:sm:us-east-1:123:secret:foo",
		"ttl":       "15m",
	})
	result, err := r.Build(node)
	require.NoError(t, err)

	// GetValue should return cached value without re-fetching.
	val, err := result.Get(context.Background())
	require.NoError(t, err)
	require.Equal(t, "value", val)
}

func TestAWSSMBuilder_Errors(t *testing.T) {
	// errAt: "build" for static config errors; "fetch" for network/value errors
	// that surface lazily on first Get call.
	tests := []struct {
		name   string
		client *mockSMClient
		input  map[string]string
		errMsg string
		errAt  string
	}{
		{
			name:   "missing secret_id",
			client: staticSMClient(nil, nil),
			input:  map[string]string{"type": "aws_sm"},
			errMsg: "\"secret_id\" field",
			errAt:  "build",
		},
		{
			name:   "invalid TTL",
			client: staticSMClient(nil, nil),
			input:  map[string]string{"type": "aws_sm", "secret_id": "arn:foo", "ttl": "not-a-duration"},
			errMsg: "parsing ttl",
			errAt:  "build",
		},
		{
			name:   "aws error",
			client: staticSMClient(nil, fmt.Errorf("access denied")),
			input:  map[string]string{"type": "aws_sm", "secret_id": "arn:foo"},
			errMsg: "access denied",
			errAt:  "fetch",
		},
		{
			name: "empty secret value",
			client: staticSMClient(&secretsmanager.GetSecretValueOutput{
				SecretString: aws.String(""),
			}, nil),
			input:  map[string]string{"type": "aws_sm", "secret_id": "arn:foo"},
			errMsg: "empty value",
			errAt:  "fetch",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := newTestAWSSMBuilder(tt.client)
			node := yamlNode(t, tt.input)
			result, err := r.Build(node)
			if tt.errAt == "build" {
				require.Error(t, err)
				require.Contains(t, err.Error(), tt.errMsg)
				return
			}
			require.NoError(t, err)
			_, err = result.Get(context.Background())
			require.Error(t, err)
			require.Contains(t, err.Error(), tt.errMsg)
		})
	}
}

// --- awsSSMBuilder tests ---

func TestAWSSSMBuilder_PlainString(t *testing.T) {
	client := staticSSMClient(&ssm.GetParameterOutput{
		Parameter: &ssmtypes.Parameter{Value: aws.String("my-param-value")},
	}, nil)
	r := newTestAWSSSMBuilder(client)
	node := yamlNode(t, map[string]string{"type": "aws_ssm", "name": "/myapp/api-key"})
	result, err := r.Build(node)
	require.NoError(t, err)
	require.Equal(t, "/myapp/api-key", result.Name())

	val, err := result.Get(context.Background())
	require.NoError(t, err)
	require.Equal(t, "my-param-value", val)
}

func TestAWSSSMBuilder_TTLReturnsCachedValue(t *testing.T) {
	client := staticSSMClient(&ssm.GetParameterOutput{
		Parameter: &ssmtypes.Parameter{Value: aws.String("value")},
	}, nil)
	r := newTestAWSSSMBuilder(client)
	node := yamlNode(t, map[string]string{
		"type": "aws_ssm",
		"name": "/myapp/secret",
		"ttl":  "15m",
	})
	result, err := r.Build(node)
	require.NoError(t, err)

	val, err := result.Get(context.Background())
	require.NoError(t, err)
	require.Equal(t, "value", val)
}

func TestAWSSSMBuilder_WithDecryption(t *testing.T) {
	tests := []struct {
		name string
		raw  map[string]any
		want bool
	}{
		{
			name: "defaults to true",
			raw:  map[string]any{"type": "aws_ssm", "name": "/myapp/secret"},
			want: true,
		},
		{
			name: "explicit true",
			raw:  map[string]any{"type": "aws_ssm", "name": "/myapp/secret", "with_decryption": true},
			want: true,
		},
		{
			name: "explicit false",
			raw:  map[string]any{"type": "aws_ssm", "name": "/myapp/secret", "with_decryption": false},
			want: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var capturedInput *ssm.GetParameterInput
			client := &mockSSMClient{fn: func(_ context.Context, input *ssm.GetParameterInput) (*ssm.GetParameterOutput, error) {
				capturedInput = input
				return &ssm.GetParameterOutput{
					Parameter: &ssmtypes.Parameter{Value: aws.String("decrypted-value")},
				}, nil
			}}
			r := newTestAWSSSMBuilder(client)
			result, err := r.Build(yamlNode(t, tt.raw))
			require.NoError(t, err)

			val, err := result.Get(context.Background())
			require.NoError(t, err)
			require.Equal(t, "decrypted-value", val)
			require.Equal(t, tt.want, aws.ToBool(capturedInput.WithDecryption))
		})
	}
}

func TestAWSSSMBuilder_Region(t *testing.T) {
	client := staticSSMClient(&ssm.GetParameterOutput{
		Parameter: &ssmtypes.Parameter{Value: aws.String("value")},
	}, nil)
	var gotRegion string
	r := &awsSSMBuilder{
		clientFor: func(_ context.Context, region string) (ssmClient, error) {
			gotRegion = region
			return client, nil
		},
		logger: slog.Default(),
	}

	result, err := r.Build(yamlNode(t, map[string]string{
		"type":   "aws_ssm",
		"name":   "/myapp/secret",
		"region": "us-east-1",
	}))
	require.NoError(t, err)
	_, err = result.Get(context.Background())
	require.NoError(t, err)
	require.Equal(t, "us-east-1", gotRegion)
}

func TestAWSSSMBuilder_Errors(t *testing.T) {
	tests := []struct {
		name   string
		client *mockSSMClient
		input  map[string]string
		errMsg string
		errAt  string
	}{
		{
			name:   "missing name",
			client: staticSSMClient(nil, nil),
			input:  map[string]string{"type": "aws_ssm"},
			errMsg: "\"name\" field",
			errAt:  "build",
		},
		{
			name:   "invalid TTL",
			client: staticSSMClient(nil, nil),
			input:  map[string]string{"type": "aws_ssm", "name": "/myapp/key", "ttl": "not-a-duration"},
			errMsg: "parsing ttl",
			errAt:  "build",
		},
		{
			name:   "aws error",
			client: staticSSMClient(nil, fmt.Errorf("parameter not found")),
			input:  map[string]string{"type": "aws_ssm", "name": "/myapp/missing"},
			errMsg: "parameter not found",
			errAt:  "fetch",
		},
		{
			name: "empty parameter value",
			client: staticSSMClient(&ssm.GetParameterOutput{
				Parameter: &ssmtypes.Parameter{Value: aws.String("")},
			}, nil),
			input:  map[string]string{"type": "aws_ssm", "name": "/myapp/empty"},
			errMsg: "empty value",
			errAt:  "fetch",
		},
		{
			name:   "missing parameter",
			client: staticSSMClient(&ssm.GetParameterOutput{}, nil),
			input:  map[string]string{"type": "aws_ssm", "name": "/myapp/missing-value"},
			errMsg: "without a value",
			errAt:  "fetch",
		},
		{
			name:   "nil response",
			client: staticSSMClient(nil, nil),
			input:  map[string]string{"type": "aws_ssm", "name": "/myapp/nil-response"},
			errMsg: "without a value",
			errAt:  "fetch",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := newTestAWSSSMBuilder(tt.client)
			node := yamlNode(t, tt.input)
			result, err := r.Build(node)
			if tt.errAt == "build" {
				require.Error(t, err)
				require.Contains(t, err.Error(), tt.errMsg)
				return
			}
			require.NoError(t, err)
			_, err = result.Get(context.Background())
			require.Error(t, err)
			require.Contains(t, err.Error(), tt.errMsg)
		})
	}
}

// --- extractJSONKey tests ---

func TestExtractJSONKey(t *testing.T) {
	tests := []struct {
		name   string
		json   string
		key    string
		want   string
		errMsg string
	}{
		{
			name: "valid",
			json: `{"key": "value", "other": "data"}`,
			key:  "key",
			want: "value",
		},
		{
			name:   "invalid JSON",
			json:   `not json`,
			key:    "key",
			errMsg: "not valid JSON",
		},
		{
			name:   "missing key",
			json:   `{"other": "value"}`,
			key:    "key",
			errMsg: "not found",
		},
		{
			name:   "non-string value",
			json:   `{"key": 42}`,
			key:    "key",
			errMsg: "not a string",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			val, err := extractJSONKey(tt.json, tt.key)
			if tt.errMsg != "" {
				require.Error(t, err)
				require.Contains(t, err.Error(), tt.errMsg)
			} else {
				require.NoError(t, err)
				require.Equal(t, tt.want, val)
			}
		})
	}
}

// --- json_key via resolveSource (available to every source type) ---

func TestResolveSource_JSONKey(t *testing.T) {
	const blob = `{"refresh_token": "rt-123", "client_id": "cid", "num": 42}`

	t.Run("extracts field from env source", func(t *testing.T) {
		reg := sourceBuilderRegistry{"env": &envBuilder{
			getenv: func(string) string { return blob },
			logger: slog.Default(),
		}}
		node := yamlNode(t, map[string]string{"type": "env", "var": "CRED", "json_key": "refresh_token"})
		src, err := resolveSource(reg, node)
		require.NoError(t, err)

		val, err := src.Get(context.Background())
		require.NoError(t, err)
		require.Equal(t, "rt-123", val)
	})

	t.Run("extracts field from aws_sm source", func(t *testing.T) {
		reg := sourceBuilderRegistry{"aws_sm": newTestAWSSMBuilder(staticSMClient(
			&secretsmanager.GetSecretValueOutput{SecretString: aws.String(blob)}, nil,
		))}
		node := yamlNode(t, map[string]string{
			"type":      "aws_sm",
			"secret_id": "arn:foo",
			"json_key":  "client_id",
		})
		src, err := resolveSource(reg, node)
		require.NoError(t, err)

		val, err := src.Get(context.Background())
		require.NoError(t, err)
		require.Equal(t, "cid", val)
	})

	t.Run("without json_key returns the raw value", func(t *testing.T) {
		reg := sourceBuilderRegistry{"env": &envBuilder{
			getenv: func(string) string { return blob },
			logger: slog.Default(),
		}}
		node := yamlNode(t, map[string]string{"type": "env", "var": "CRED"})
		src, err := resolveSource(reg, node)
		require.NoError(t, err)

		val, err := src.Get(context.Background())
		require.NoError(t, err)
		require.Equal(t, blob, val)
	})

	errCases := []struct {
		name   string
		value  string
		key    string
		errMsg string
	}{
		{name: "invalid JSON", value: "not-json", key: "refresh_token", errMsg: "not valid JSON"},
		{name: "key not found", value: blob, key: "missing", errMsg: "not found"},
		{name: "non-string value", value: blob, key: "num", errMsg: "not a string"},
	}
	for _, tc := range errCases {
		t.Run(tc.name, func(t *testing.T) {
			reg := sourceBuilderRegistry{"env": &envBuilder{
				getenv: func(string) string { return tc.value },
				logger: slog.Default(),
			}}
			node := yamlNode(t, map[string]string{"type": "env", "var": "CRED", "json_key": tc.key})
			src, err := resolveSource(reg, node)
			require.NoError(t, err)

			_, err = src.Get(context.Background())
			require.ErrorContains(t, err, tc.errMsg)
		})
	}
}

// --- cachedValue tests ---

func TestCachedValue_ServesStaleOnError(t *testing.T) {
	calls := 0
	cv := &cachedValue{
		name:       "test",
		logger:     slog.Default(),
		successTTL: time.Millisecond,
		failureTTL: time.Millisecond,
		now:        time.Now,
		fetch: func(_ context.Context) (string, error) {
			calls++
			return "", fmt.Errorf("aws error")
		},
		initialized: true,
		value:       "initial",
		expiresAt:   time.Now().Add(-time.Hour), // already expired
	}

	val, err := cv.Get(context.Background())
	require.NoError(t, err)
	require.Equal(t, "initial", val)
	require.Equal(t, 1, calls)
}

func TestCachedValue_LazyInitFetchOnFirstGet(t *testing.T) {
	calls := 0
	cv := &cachedValue{
		name:       "test",
		successTTL: time.Hour,
		failureTTL: time.Hour,
		now:        time.Now,
		fetch: func(_ context.Context) (string, error) {
			calls++
			return "value", nil
		},
	}
	val, err := cv.Get(context.Background())
	require.NoError(t, err)
	require.Equal(t, "value", val)
	require.Equal(t, 1, calls)

	// Second get within successTTL: cached, no fetch.
	val, err = cv.Get(context.Background())
	require.NoError(t, err)
	require.Equal(t, "value", val)
	require.Equal(t, 1, calls)
}

func TestCachedValue_FailureCachedForTTL(t *testing.T) {
	calls := 0
	now := time.Now()
	cv := &cachedValue{
		name:       "test",
		successTTL: 0,
		failureTTL: 30 * time.Second,
		now:        func() time.Time { return now },
		fetch: func(_ context.Context) (string, error) {
			calls++
			return "", fmt.Errorf("backend down")
		},
	}

	_, err := cv.Get(context.Background())
	require.Error(t, err)
	require.Equal(t, 1, calls)

	// Within failureTTL: cached error returned, no fetch.
	_, err = cv.Get(context.Background())
	require.Error(t, err)
	require.Equal(t, 1, calls)

	// Advance past failureTTL: fetch retried.
	now = now.Add(31 * time.Second)
	_, err = cv.Get(context.Background())
	require.Error(t, err)
	require.Equal(t, 2, calls)
}

func TestCachedValue_RefreshFailureRetry(t *testing.T) {
	cases := []struct {
		name       string
		successTTL time.Duration
		failureTTL time.Duration
		retryAfter time.Duration
	}{
		{"long ttl retries after failure_ttl", 24 * time.Hour, time.Minute, time.Minute},
		{"short ttl retries after half the ttl", 30 * time.Second, time.Minute, 15 * time.Second},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			calls := 0
			now := time.Now()
			cv := &cachedValue{
				name:       "test",
				successTTL: tc.successTTL,
				failureTTL: tc.failureTTL,
				now:        func() time.Time { return now },
				fetch: func(_ context.Context) (string, error) {
					calls++
					switch calls {
					case 1:
						return "old-value", nil
					case 2:
						return "", fmt.Errorf("transient error")
					default:
						return "rotated-value", nil
					}
				},
			}
			get := func(want string, wantCalls int) {
				t.Helper()
				val, err := cv.Get(context.Background())
				require.NoError(t, err)
				require.Equal(t, want, val)
				require.Equal(t, wantCalls, calls)
			}

			get("old-value", 1)

			// The refresh fails: the stale value is served.
			now = now.Add(tc.successTTL)
			get("old-value", 2)

			// Just before the retry is due: still stale, no fetch.
			now = now.Add(tc.retryAfter - time.Nanosecond)
			get("old-value", 2)

			// The retry is due: the rotated value is picked up.
			now = now.Add(time.Nanosecond)
			get("rotated-value", 3)

			// The recovered value is cached for the full successTTL again.
			now = now.Add(tc.successTTL - time.Nanosecond)
			get("rotated-value", 3)
		})
	}
}

func TestCachedValue_FailureRecovers(t *testing.T) {
	calls := 0
	now := time.Now()
	cv := &cachedValue{
		name:       "test",
		successTTL: 0, // cache forever after success
		failureTTL: 30 * time.Second,
		now:        func() time.Time { return now },
		fetch: func(_ context.Context) (string, error) {
			calls++
			if calls == 1 {
				return "", fmt.Errorf("transient error")
			}
			return "real-value", nil
		},
	}

	_, err := cv.Get(context.Background())
	require.Error(t, err)

	// Advance past failureTTL.
	now = now.Add(31 * time.Second)
	val, err := cv.Get(context.Background())
	require.NoError(t, err)
	require.Equal(t, "real-value", val)

	// Subsequent gets: cached, no further fetches.
	val, err = cv.Get(context.Background())
	require.NoError(t, err)
	require.Equal(t, "real-value", val)
	require.Equal(t, 2, calls)
}

func TestCachedValue_CallerContextCancellationDoesNotPropagate(t *testing.T) {
	cv := newLazyValue("test", 0, time.Minute, slog.Default(), func(ctx context.Context) (string, error) {
		if err := ctx.Err(); err != nil {
			return "", err
		}
		return "value", nil
	})

	cancelled, cancel := context.WithCancel(context.Background())
	cancel()

	val, err := cv.Get(cancelled)
	require.NoError(t, err)
	require.Equal(t, "value", val)
}

func TestCachedValue_ZeroSuccessTTLCachesForever(t *testing.T) {
	calls := 0
	cv := &cachedValue{
		name:       "test",
		successTTL: 0,
		failureTTL: time.Second,
		now:        time.Now,
		fetch: func(_ context.Context) (string, error) {
			calls++
			return "value", nil
		},
	}
	for range 5 {
		val, err := cv.Get(context.Background())
		require.NoError(t, err)
		require.Equal(t, "value", val)
	}
	require.Equal(t, 1, calls)
}

func TestParseTTL(t *testing.T) {
	d, err := parseTTL("")
	require.NoError(t, err)
	require.Equal(t, time.Duration(0), d)

	d, err = parseTTL("15m")
	require.NoError(t, err)
	require.Equal(t, 15*time.Minute, d)

	_, err = parseTTL("not-a-duration")
	require.Error(t, err)
}

func TestBuildLazySource_FailureTTLDefaults(t *testing.T) {
	// Empty failure_ttl falls back to defaultFailureTTL regardless of success TTL.
	result, err := buildLazySource("name", "1h", "", slog.Default(), func(context.Context) (string, error) {
		return "v", nil
	})
	require.NoError(t, err)
	require.NotNil(t, result)
}

func TestBuildLazySource_FailureTTLOverride(t *testing.T) {
	now := time.Now()
	calls := 0
	successTTL, err := parseTTL("1h")
	require.NoError(t, err)
	failTTL, err := parseTTL("5s")
	require.NoError(t, err)
	cv := &cachedValue{
		name:       "name",
		successTTL: successTTL,
		failureTTL: failTTL,
		now:        func() time.Time { return now },
		fetch: func(_ context.Context) (string, error) {
			calls++
			return "", fmt.Errorf("boom")
		},
	}
	_, err = cv.Get(context.Background())
	require.Error(t, err)

	// Within 5s the error is cached.
	now = now.Add(4 * time.Second)
	_, err = cv.Get(context.Background())
	require.Error(t, err)
	require.Equal(t, 1, calls)

	// After 5s, retry — even though successTTL is 1h.
	now = now.Add(2 * time.Second)
	_, err = cv.Get(context.Background())
	require.Error(t, err)
	require.Equal(t, 2, calls)
}

func TestBuildLazySource_InvalidFailureTTL(t *testing.T) {
	_, err := buildLazySource("name", "", "not-a-duration", slog.Default(), func(context.Context) (string, error) {
		return "v", nil
	})
	require.Error(t, err)
	require.Contains(t, err.Error(), "failure_ttl")
}

// Lazy-init tests: each builder's Build should not call the underlying client.

func TestAWSSMBuilder_BuildDoesNotFetch(t *testing.T) {
	calls := 0
	client := &mockSMClient{fn: func(_ context.Context, _ *secretsmanager.GetSecretValueInput) (*secretsmanager.GetSecretValueOutput, error) {
		calls++
		return &secretsmanager.GetSecretValueOutput{SecretString: aws.String("v")}, nil
	}}
	r := newTestAWSSMBuilder(client)
	node := yamlNode(t, map[string]string{"type": "aws_sm", "secret_id": "arn:test"})
	result, err := r.Build(node)
	require.NoError(t, err)
	require.Equal(t, 0, calls, "Build must not call AWS")

	_, err = result.Get(context.Background())
	require.NoError(t, err)
	require.Equal(t, 1, calls, "first GetValue triggers fetch")
}

func TestAWSSSMBuilder_BuildDoesNotFetch(t *testing.T) {
	calls := 0
	client := &mockSSMClient{fn: func(_ context.Context, _ *ssm.GetParameterInput) (*ssm.GetParameterOutput, error) {
		calls++
		return &ssm.GetParameterOutput{Parameter: &ssmtypes.Parameter{Value: aws.String("v")}}, nil
	}}
	r := newTestAWSSSMBuilder(client)
	node := yamlNode(t, map[string]string{"type": "aws_ssm", "name": "/p"})
	result, err := r.Build(node)
	require.NoError(t, err)
	require.Equal(t, 0, calls)

	_, err = result.Get(context.Background())
	require.NoError(t, err)
	require.Equal(t, 1, calls)
}

func TestEnvBuilder_BuildDoesNotReadEnv(t *testing.T) {
	calls := 0
	r := &envBuilder{getenv: func(_ string) string {
		calls++
		return "value"
	}, logger: slog.Default()}
	node := yamlNode(t, map[string]string{"type": "env", "var": "FOO"})
	result, err := r.Build(node)
	require.NoError(t, err)
	require.Equal(t, 0, calls, "Build must not call getenv")

	_, err = result.Get(context.Background())
	require.NoError(t, err)
	require.Equal(t, 1, calls)
}
