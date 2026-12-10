package secrets

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"golang.org/x/oauth2"
	"golang.org/x/oauth2/google"
	"gopkg.in/yaml.v3"

	"github.com/ironsh/iron-proxy/internal/transform"
)

func mustYAMLNode(t *testing.T, raw string) yaml.Node {
	t.Helper()
	var doc yaml.Node
	require.NoError(t, yaml.Unmarshal([]byte(raw), &doc))
	require.NotEmpty(t, doc.Content)
	return *doc.Content[0]
}

func generateTestServiceAccountJSON(t *testing.T, tokenURI string) []byte {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	pkcs8, err := x509.MarshalPKCS8PrivateKey(key)
	require.NoError(t, err)
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pkcs8})

	sa := map[string]string{
		"type":         "service_account",
		"project_id":   "test-project",
		"private_key":  string(pemBytes),
		"client_email": "test-sa@test-project.iam.gserviceaccount.com",
		"token_uri":    tokenURI,
	}
	b, err := json.Marshal(sa)
	require.NoError(t, err)
	return b
}

func startFakeTokenServer(t *testing.T, token string) (*httptest.Server, *atomic.Int64) {
	t.Helper()
	var calls atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		_, _ = io.Copy(io.Discard, r.Body) // drain request body
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"access_token": token,
			"token_type":   "Bearer",
			"expires_in":   3600,
		})
	}))
	t.Cleanup(srv.Close)
	return srv, &calls
}

func encodeGCPSMPayload(secret string) map[string]any {
	crc := int64(crc32.Checksum([]byte(secret), crc32cTable))
	return map[string]any{
		"payload": map[string]any{
			"data":       base64.StdEncoding.EncodeToString([]byte(secret)),
			"dataCrc32c": strconv.FormatInt(crc, 10),
		},
	}
}

func TestResolveGCPSMSecret(t *testing.T) {
	cases := []struct {
		name         string
		cfg          gcpSMConfig
		wantResource string
		wantLocation string
		wantErr      string
	}{
		{
			name:         "project and secret defaults to latest",
			cfg:          gcpSMConfig{Project: "my-proj", Secret: "api-key"},
			wantResource: "projects/my-proj/secrets/api-key/versions/latest",
		},
		{
			name:         "project secret and numeric version",
			cfg:          gcpSMConfig{Project: "123456789", Secret: "api_key-1", Version: "3"},
			wantResource: "projects/123456789/secrets/api_key-1/versions/3",
		},
		{
			name:         "project secret and alias version",
			cfg:          gcpSMConfig{Project: "my-proj", Secret: "api-key", Version: "prod"},
			wantResource: "projects/my-proj/secrets/api-key/versions/prod",
		},
		{
			name:         "regional secret with project and location",
			cfg:          gcpSMConfig{Project: "my-proj", Location: "us-central1", Secret: "api-key", Version: "2"},
			wantResource: "projects/my-proj/locations/us-central1/secrets/api-key/versions/2",
			wantLocation: "us-central1",
		},
		{
			name:         "full global resource name with version",
			cfg:          gcpSMConfig{Secret: "projects/my-proj/secrets/api-key/versions/5"},
			wantResource: "projects/my-proj/secrets/api-key/versions/5",
		},
		{
			name:         "full global resource name without version defaults to latest",
			cfg:          gcpSMConfig{Secret: "projects/my-proj/secrets/api-key"},
			wantResource: "projects/my-proj/secrets/api-key/versions/latest",
		},
		{
			name:         "full global resource name with explicit version",
			cfg:          gcpSMConfig{Secret: "projects/my-proj/secrets/api-key", Version: "7"},
			wantResource: "projects/my-proj/secrets/api-key/versions/7",
		},
		{
			name:         "full regional resource name with version",
			cfg:          gcpSMConfig{Secret: "projects/my-proj/locations/europe-west4/secrets/api-key/versions/latest"},
			wantResource: "projects/my-proj/locations/europe-west4/secrets/api-key/versions/latest",
			wantLocation: "europe-west4",
		},
		{
			name:         "full regional resource name without version",
			cfg:          gcpSMConfig{Secret: "projects/my-proj/locations/asia-northeast1/secrets/api-key", Version: "4"},
			wantResource: "projects/my-proj/locations/asia-northeast1/secrets/api-key/versions/4",
			wantLocation: "asia-northeast1",
		},
		{
			name:    "missing secret",
			cfg:     gcpSMConfig{Project: "my-proj"},
			wantErr: `requires "secret" field`,
		},
		{
			name:    "short secret without project",
			cfg:     gcpSMConfig{Secret: "api-key"},
			wantErr: `requires "project" field`,
		},
		{
			name:    "full resource name combined with project",
			cfg:     gcpSMConfig{Project: "other", Secret: "projects/my-proj/secrets/api-key"},
			wantErr: `"project" cannot be combined`,
		},
		{
			name:    "full resource name combined with location",
			cfg:     gcpSMConfig{Location: "us-central1", Secret: "projects/my-proj/secrets/api-key"},
			wantErr: `"location" cannot be combined`,
		},
		{
			name:    "versioned full resource name combined with version",
			cfg:     gcpSMConfig{Secret: "projects/my-proj/secrets/api-key/versions/1", Version: "2"},
			wantErr: `"version" cannot be combined`,
		},
		{
			name:    "versioned regional resource name combined with version",
			cfg:     gcpSMConfig{Secret: "projects/my-proj/locations/us-central1/secrets/api-key/versions/1", Version: "2"},
			wantErr: `"version" cannot be combined`,
		},
		{
			name:    "malformed full resource name",
			cfg:     gcpSMConfig{Secret: "projects/my-proj/wrong/api-key"},
			wantErr: "invalid secret resource name",
		},
		{
			name:    "invalid project with traversal",
			cfg:     gcpSMConfig{Project: "my..proj", Secret: "api-key"},
			wantErr: "invalid GCP project",
		},
		{
			name:    "invalid location hostname injection",
			cfg:     gcpSMConfig{Project: "my-proj", Location: "us-central1.evil.example", Secret: "api-key"},
			wantErr: "invalid GCP location",
		},
		{
			name:    "invalid location uppercase",
			cfg:     gcpSMConfig{Project: "my-proj", Location: "US-CENTRAL1", Secret: "api-key"},
			wantErr: "invalid GCP location",
		},
		{
			name:    "invalid secret name with slash",
			cfg:     gcpSMConfig{Project: "my-proj", Secret: "api/key"},
			wantErr: "invalid GCP secret name",
		},
		{
			name:    "invalid version with query",
			cfg:     gcpSMConfig{Project: "my-proj", Secret: "api-key", Version: "latest?foo=bar"},
			wantErr: "invalid GCP secret version",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			gotRes, gotLoc, err := resolveGCPSMSecret(tc.cfg)
			if tc.wantErr != "" {
				require.Error(t, err)
				require.ErrorContains(t, err, tc.wantErr)
				return
			}
			require.NoError(t, err)
			require.Equal(t, tc.wantResource, gotRes)
			require.Equal(t, tc.wantLocation, gotLoc)
		})
	}
}

func TestGCPSMBuilder_ConfigErrors(t *testing.T) {
	cases := []struct {
		name    string
		yaml    string
		wantErr string
	}{
		{
			name:    "missing secret",
			yaml:    "type: gcp_sm\nproject: my-proj\n",
			wantErr: `requires "secret" field`,
		},
		{
			name: "keyfile_path and keyfile both set",
			yaml: `
type: gcp_sm
project: my-proj
secret: api-key
keyfile_path: /tmp/sa.json
keyfile:
  type: env
  var: GCP_SA
`,
			wantErr: "at most one of",
		},
		{
			name: "keyfile_path and credentials_provider both set",
			yaml: `
type: gcp_sm
project: my-proj
secret: api-key
keyfile_path: /tmp/sa.json
credentials_provider:
  type: workload_identity
`,
			wantErr: "at most one of",
		},
		{
			name: "keyfile and credentials_provider both set",
			yaml: `
type: gcp_sm
project: my-proj
secret: api-key
keyfile:
  type: env
  var: GCP_SA
credentials_provider:
  type: workload_identity
`,
			wantErr: "at most one of",
		},
		{
			name: "credentials_provider missing type",
			yaml: `
type: gcp_sm
project: my-proj
secret: api-key
credentials_provider: {}
`,
			wantErr: "credentials_provider.type is required",
		},
		{
			name: "credentials_provider unsupported type",
			yaml: `
type: gcp_sm
project: my-proj
secret: api-key
credentials_provider:
  type: unknown_provider
`,
			wantErr: `unsupported credentials_provider type "unknown_provider"`,
		},
		{
			name: "invalid nested keyfile source",
			yaml: `
type: gcp_sm
project: my-proj
secret: api-key
keyfile:
  type: env
`,
			wantErr: "building keyfile source",
		},
		{
			name:    "invalid ttl",
			yaml:    "type: gcp_sm\nproject: my-proj\nsecret: api-key\nttl: notaduration\n",
			wantErr: "parsing ttl",
		},
		{
			name:    "invalid failure_ttl",
			yaml:    "type: gcp_sm\nproject: my-proj\nsecret: api-key\nfailure_ttl: nope\n",
			wantErr: "parsing failure_ttl",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			b := newGCPSMBuilder(nil)
			_, err := b.Build(mustYAMLNode(t, tc.yaml))
			require.Error(t, err)
			require.ErrorContains(t, err, tc.wantErr)
		})
	}
}

func TestGCPSMBuilder_BuildIsLazy(t *testing.T) {
	readCalled := false
	adcCalled := false
	apiCalled := false

	apiSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		apiCalled = true
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer apiSrv.Close()

	b := newGCPSMBuilder(nil)
	b.readFile = func(string) ([]byte, error) {
		readCalled = true
		return nil, errors.New("should not read during Build")
	}
	b.defaultCredentials = func(context.Context, ...string) (*google.Credentials, error) {
		adcCalled = true
		return nil, errors.New("should not load ADC during Build")
	}
	b.endpointFor = func(string) string { return apiSrv.URL }

	_, err := b.Build(mustYAMLNode(t, `
type: gcp_sm
project: my-proj
secret: api-key
keyfile_path: /nonexistent/sa.json
`))
	require.NoError(t, err)

	_, err = b.Build(mustYAMLNode(t, `
type: gcp_sm
project: my-proj
secret: api-key
credentials_provider:
  type: workload_identity
`))
	require.NoError(t, err)

	require.False(t, readCalled, "Build must not read keyfile")
	require.False(t, adcCalled, "Build must not load default credentials")
	require.False(t, apiCalled, "Build must not call Secret Manager API")
}

func TestGCPSMBuilder_ServiceAccountKeyfilePath(t *testing.T) {
	const wantToken = "sa-keyfile-access-token"
	const wantSecret = "super-secret-value"

	tokenSrv, tokenCalls := startFakeTokenServer(t, wantToken)
	saJSON := generateTestServiceAccountJSON(t, tokenSrv.URL)

	var gotPath, gotAuth string
	smSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		gotAuth = r.Header.Get("Authorization")
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(encodeGCPSMPayload(wantSecret))
	}))
	defer smSrv.Close()

	var readCalls atomic.Int64
	b := newGCPSMBuilder(nil)
	b.allowCustomTokenURL = true
	b.readFile = func(path string) ([]byte, error) {
		require.Equal(t, "/etc/iron-proxy/sa.json", path)
		readCalls.Add(1)
		return saJSON, nil
	}
	b.endpointFor = func(string) string { return smSrv.URL }

	src1, err := b.Build(mustYAMLNode(t, `
type: gcp_sm
project: my-proj
secret: my-secret
version: "2"
keyfile_path: /etc/iron-proxy/sa.json
`))
	require.NoError(t, err)
	require.Equal(t, "projects/my-proj/secrets/my-secret/versions/2", src1.Name())

	src2, err := b.Build(mustYAMLNode(t, `
type: gcp_sm
secret: projects/my-proj/secrets/other-secret/versions/latest
keyfile_path: /etc/iron-proxy/sa.json
`))
	require.NoError(t, err)

	val, err := src1.Get(context.Background())
	require.NoError(t, err)
	require.Equal(t, wantSecret, val)
	require.Equal(t, "/v1/projects/my-proj/secrets/my-secret/versions/2:access", gotPath)
	require.Equal(t, "Bearer "+wantToken, gotAuth)

	// Second source with the same keyfile_path reuses the cached token source.
	val2, err := src2.Get(context.Background())
	require.NoError(t, err)
	require.Equal(t, wantSecret, val2)
	require.Equal(t, int64(1), readCalls.Load(), "keyfile_path should be read once and cached")
	require.Equal(t, int64(1), tokenCalls.Load(), "token endpoint should be hit once and cached")
}

func TestGCPSMBuilder_ServiceAccountNestedKeyfile(t *testing.T) {
	const wantToken = "nested-sa-access-token"
	const wantSecret = "secret-from-nested-sa"

	tokenSrv, tokenCalls := startFakeTokenServer(t, wantToken)
	saJSON := generateTestServiceAccountJSON(t, tokenSrv.URL)

	var gotAuth string
	smSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(encodeGCPSMPayload(wantSecret))
	}))
	defer smSrv.Close()

	t.Setenv("TEST_GCP_SM_SA_JSON", string(saJSON))

	b := newGCPSMBuilder(nil)
	b.allowCustomTokenURL = true
	b.endpointFor = func(string) string { return smSrv.URL }

	src, err := b.Build(mustYAMLNode(t, `
type: gcp_sm
project: my-proj
secret: nested-secret
keyfile:
  type: env
  var: TEST_GCP_SM_SA_JSON
`))
	require.NoError(t, err)

	val, err := src.Get(context.Background())
	require.NoError(t, err)
	require.Equal(t, wantSecret, val)
	require.Equal(t, "Bearer "+wantToken, gotAuth)
	require.Equal(t, int64(1), tokenCalls.Load())
}

func TestGCPSMBuilder_WorkloadIdentity(t *testing.T) {
	cases := []struct {
		name string
		yaml string
	}{
		{
			name: "explicit workload_identity provider",
			yaml: `
type: gcp_sm
project: my-proj
secret: wi-secret
credentials_provider:
  type: workload_identity
`,
		},
		{
			name: "default ADC when no credential option is set",
			yaml: `
type: gcp_sm
project: my-proj
secret: wi-secret
`,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			const wantToken = "wi-bearer-token"
			const wantSecret = "wi-secret-value"

			var gotAuth string
			smSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				gotAuth = r.Header.Get("Authorization")
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(encodeGCPSMPayload(wantSecret))
			}))
			defer smSrv.Close()

			var gotScopes []string
			b := newGCPSMBuilder(nil)
			b.defaultCredentials = func(_ context.Context, scopes ...string) (*google.Credentials, error) {
				gotScopes = scopes
				return &google.Credentials{
					TokenSource: oauth2.StaticTokenSource(&oauth2.Token{AccessToken: wantToken}),
				}, nil
			}
			b.endpointFor = func(string) string { return smSrv.URL }

			src, err := b.Build(mustYAMLNode(t, tc.yaml))
			require.NoError(t, err)

			val, err := src.Get(context.Background())
			require.NoError(t, err)
			require.Equal(t, wantSecret, val)
			require.Equal(t, "Bearer "+wantToken, gotAuth)
			require.Equal(t, []string{gcpSMScope}, gotScopes)
		})
	}
}

func TestGCPSMBuilder_WorkloadIdentityRealADC(t *testing.T) {
	const wantToken = "adc-real-flow-token"
	const wantSecret = "adc-secret-value"

	tokenSrv, tokenCalls := startFakeTokenServer(t, wantToken)
	saJSON := generateTestServiceAccountJSON(t, tokenSrv.URL)
	keyPath := filepath.Join(t.TempDir(), "adc.json")
	require.NoError(t, os.WriteFile(keyPath, saJSON, 0o600))
	t.Setenv("GOOGLE_APPLICATION_CREDENTIALS", keyPath)

	var gotAuth string
	smSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(encodeGCPSMPayload(wantSecret))
	}))
	defer smSrv.Close()

	b := newGCPSMBuilder(nil)
	b.endpointFor = func(string) string { return smSrv.URL }

	src, err := b.Build(mustYAMLNode(t, `
type: gcp_sm
secret: projects/my-proj/secrets/adc-secret/versions/latest
credentials_provider:
  type: workload_identity
`))
	require.NoError(t, err)

	val, err := src.Get(context.Background())
	require.NoError(t, err)
	require.Equal(t, wantSecret, val)
	require.Equal(t, "Bearer "+wantToken, gotAuth)
	require.Equal(t, int64(1), tokenCalls.Load())
}

func TestGCPSMBuilder_RegionalEndpoint(t *testing.T) {
	b := newGCPSMBuilder(nil)
	require.Equal(t, "https://secretmanager.googleapis.com", b.endpoint(""))
	require.Equal(t, "https://secretmanager.us-central1.rep.googleapis.com", b.endpoint("us-central1"))

	var gotLocation, gotPath string
	smSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(encodeGCPSMPayload("regional-val"))
	}))
	defer smSrv.Close()

	b.defaultCredentials = func(context.Context, ...string) (*google.Credentials, error) {
		return &google.Credentials{
			TokenSource: oauth2.StaticTokenSource(&oauth2.Token{AccessToken: "tok"}),
		}, nil
	}
	b.endpointFor = func(loc string) string {
		gotLocation = loc
		return smSrv.URL
	}

	src, err := b.Build(mustYAMLNode(t, `
type: gcp_sm
secret: projects/my-proj/locations/europe-west4/secrets/reg-secret/versions/1
`))
	require.NoError(t, err)

	val, err := src.Get(context.Background())
	require.NoError(t, err)
	require.Equal(t, "regional-val", val)
	require.Equal(t, "europe-west4", gotLocation)
	require.Equal(t, "/v1/projects/my-proj/locations/europe-west4/secrets/reg-secret/versions/1:access", gotPath)
}

func TestGCPSMBuilder_JSONKey(t *testing.T) {
	smSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(encodeGCPSMPayload(`{"api_key":"sk-gcp-123","other":"ignored"}`))
	}))
	defer smSrv.Close()

	b := newGCPSMBuilder(nil)
	b.defaultCredentials = func(context.Context, ...string) (*google.Credentials, error) {
		return &google.Credentials{
			TokenSource: oauth2.StaticTokenSource(&oauth2.Token{AccessToken: "tok"}),
		}, nil
	}
	b.endpointFor = func(string) string { return smSrv.URL }

	reg := sourceBuilderRegistry{"gcp_sm": b}
	src, err := resolveSource(reg, mustYAMLNode(t, `
type: gcp_sm
project: my-proj
secret: json-secret
json_key: api_key
`))
	require.NoError(t, err)

	val, err := src.Get(context.Background())
	require.NoError(t, err)
	require.Equal(t, "sk-gcp-123", val)
}

func TestGCPSMBuilder_CRC32CFormats(t *testing.T) {
	const secretVal = "crc-test-secret"
	crc := int64(crc32.Checksum([]byte(secretVal), crc32cTable))
	b64 := base64.StdEncoding.EncodeToString([]byte(secretVal))

	cases := []struct {
		name string
		body string
	}{
		{
			name: "string crc32c",
			body: fmt.Sprintf(`{"payload":{"data":%q,"dataCrc32c":%q}}`, b64, strconv.FormatInt(crc, 10)),
		},
		{
			name: "numeric crc32c",
			body: fmt.Sprintf(`{"payload":{"data":%q,"dataCrc32c":%d}}`, b64, crc),
		},
		{
			name: "omitted crc32c",
			body: fmt.Sprintf(`{"payload":{"data":%q}}`, b64),
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			smSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				_, _ = io.WriteString(w, tc.body)
			}))
			defer smSrv.Close()

			b := newGCPSMBuilder(nil)
			b.defaultCredentials = func(context.Context, ...string) (*google.Credentials, error) {
				return &google.Credentials{
					TokenSource: oauth2.StaticTokenSource(&oauth2.Token{AccessToken: "tok"}),
				}, nil
			}
			b.endpointFor = func(string) string { return smSrv.URL }

			src, err := b.Build(mustYAMLNode(t, "type: gcp_sm\nproject: p\nsecret: s\n"))
			require.NoError(t, err)
			val, err := src.Get(context.Background())
			require.NoError(t, err)
			require.Equal(t, secretVal, val)
		})
	}
}

func TestGCPSMBuilder_FetchErrorsAndSecretConfinement(t *testing.T) {
	const canarySecret = "TOP_SECRET_CANARY_VALUE_99999"

	cases := []struct {
		name        string
		statusCode  int
		body        string
		tokenSource oauth2.TokenSource
		adcErr      error
		wantErr     string
	}{
		{
			name:       "API 403 with google error envelope strips message",
			statusCode: http.StatusForbidden,
			body:       `{"error":{"code":403,"message":"Permission denied: ` + canarySecret + `","status":"PERMISSION_DENIED"}}`,
			wantErr:    "HTTP 403 (PERMISSION_DENIED)",
		},
		{
			name:       "API 404 with google error envelope strips message",
			statusCode: http.StatusNotFound,
			body:       `{"error":{"code":404,"message":"Not found: ` + canarySecret + `","status":"NOT_FOUND"}}`,
			wantErr:    "HTTP 404 (NOT_FOUND)",
		},
		{
			name:       "API error with arbitrary status string is sanitized",
			statusCode: http.StatusBadRequest,
			body:       `{"error":{"code":400,"status":"` + canarySecret + `"}}`,
			wantErr:    "HTTP 400",
		},
		{
			name:        "OAuth RetrieveError body is stripped",
			statusCode:  http.StatusOK,
			tokenSource: errTokenSource{err: &oauth2.RetrieveError{Response: &http.Response{StatusCode: http.StatusBadRequest}, Body: []byte(`{"error":"invalid_grant","detail":"` + canarySecret + `"}`), ErrorCode: "invalid_grant"}},
			wantErr:     "invalid_grant",
		},
		{
			name:        "OAuth RetrieveError without ErrorCode uses HTTP status",
			statusCode:  http.StatusOK,
			tokenSource: errTokenSource{err: &oauth2.RetrieveError{Response: &http.Response{StatusCode: http.StatusBadGateway}, Body: []byte(canarySecret)}},
			wantErr:     "token endpoint returned HTTP 502",
		},
		{
			name:       "API 500 with plain text body",
			statusCode: http.StatusInternalServerError,
			body:       "internal error",
			wantErr:    "HTTP 500",
		},
		{
			name:       "invalid JSON in 200 response does not leak body",
			statusCode: http.StatusOK,
			body:       `not-json-` + canarySecret,
			wantErr:    "invalid JSON",
		},
		{
			name:       "missing payload",
			statusCode: http.StatusOK,
			body:       `{"name":"projects/p/secrets/s/versions/1"}`,
			wantErr:    "resolved without payload",
		},
		{
			name:       "invalid base64 does not leak payload",
			statusCode: http.StatusOK,
			body:       `{"payload":{"data":"!!!` + canarySecret + `!!!"}}`,
			wantErr:    "invalid base64",
		},
		{
			name:       "CRC32C mismatch does not leak secret",
			statusCode: http.StatusOK,
			body:       fmt.Sprintf(`{"payload":{"data":%q,"dataCrc32c":"1"}}`, base64.StdEncoding.EncodeToString([]byte(canarySecret))),
			wantErr:    "failed CRC32C integrity check",
		},
		{
			name:       "empty secret payload",
			statusCode: http.StatusOK,
			body:       `{"payload":{"data":""}}`,
			wantErr:    "resolved to empty value",
		},
		{
			name:        "empty access token",
			statusCode:  http.StatusOK,
			tokenSource: oauth2.StaticTokenSource(&oauth2.Token{AccessToken: ""}),
			wantErr:     "empty access token",
		},
		{
			name:    "default credentials error",
			adcErr:  errors.New("no ADC available"),
			wantErr: "loading GCP default credentials: no ADC available",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			smSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(tc.statusCode)
				_, _ = io.WriteString(w, tc.body)
			}))
			defer smSrv.Close()

			b := newGCPSMBuilder(nil)
			b.defaultCredentials = func(context.Context, ...string) (*google.Credentials, error) {
				if tc.adcErr != nil {
					return nil, tc.adcErr
				}
				ts := tc.tokenSource
				if ts == nil {
					ts = oauth2.StaticTokenSource(&oauth2.Token{AccessToken: "tok"})
				}
				return &google.Credentials{TokenSource: ts}, nil
			}
			b.endpointFor = func(string) string { return smSrv.URL }

			src, err := b.Build(mustYAMLNode(t, "type: gcp_sm\nproject: p\nsecret: s\n"))
			require.NoError(t, err)

			_, err = src.Get(context.Background())
			require.Error(t, err)
			require.ErrorContains(t, err, tc.wantErr)
			require.NotContains(t, err.Error(), canarySecret, "real secret value must never appear in error messages")
		})
	}
}

func TestGCPSMBuilder_TTLRefreshAndConcurrentAccess(t *testing.T) {
	var fetches atomic.Int64
	smSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := fetches.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(encodeGCPSMPayload(fmt.Sprintf("val-%d", n)))
	}))
	defer smSrv.Close()

	b := newGCPSMBuilder(nil)
	b.defaultCredentials = func(context.Context, ...string) (*google.Credentials, error) {
		return &google.Credentials{
			TokenSource: oauth2.StaticTokenSource(&oauth2.Token{AccessToken: "tok"}),
		}, nil
	}
	b.endpointFor = func(string) string { return smSrv.URL }

	src, err := b.Build(mustYAMLNode(t, `
type: gcp_sm
project: my-proj
secret: rotating-secret
ttl: 1m
`))
	require.NoError(t, err)

	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	cv := src.(*cachedValue)
	cv.now = func() time.Time { return now }

	// Concurrent reads before TTL expiry should only fetch once.
	var wg sync.WaitGroup
	for range 10 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			v, err := src.Get(context.Background())
			require.NoError(t, err)
			require.Equal(t, "val-1", v)
		}()
	}
	wg.Wait()
	require.Equal(t, int64(1), fetches.Load())

	// Advance past TTL -> triggers refresh.
	now = now.Add(2 * time.Minute)
	v, err := src.Get(context.Background())
	require.NoError(t, err)
	require.Equal(t, "val-2", v)
	require.Equal(t, int64(2), fetches.Load())
}

func TestGCPSMBuilder_UsesOutboundDialer(t *testing.T) {
	const wantToken = "dialed-token"
	const wantSecret = "dialed-secret"

	tokenSrv, _ := startFakeTokenServer(t, wantToken)
	saJSON := generateTestServiceAccountJSON(t, tokenSrv.URL)

	smSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(encodeGCPSMPayload(wantSecret))
	}))
	defer smSrv.Close()

	var dialCalls atomic.Int64
	baseDialer := &net.Dialer{Timeout: 5 * time.Second}
	transform.SetOutboundDialer(func(ctx context.Context, network, addr string) (net.Conn, error) {
		dialCalls.Add(1)
		return baseDialer.DialContext(ctx, network, addr)
	})
	t.Cleanup(func() { transform.SetOutboundDialer(nil) })

	b := newGCPSMBuilder(nil)
	b.allowCustomTokenURL = true
	b.readFile = func(string) ([]byte, error) { return saJSON, nil }
	b.endpointFor = func(string) string { return smSrv.URL }

	src, err := b.Build(mustYAMLNode(t, `
type: gcp_sm
project: my-proj
secret: dialed-secret
keyfile_path: /tmp/sa.json
`))
	require.NoError(t, err)

	val, err := src.Get(context.Background())
	require.NoError(t, err)
	require.Equal(t, wantSecret, val)
	require.GreaterOrEqual(t, dialCalls.Load(), int64(2), "both token exchange and Secret Manager API call must use the outbound dialer")
}

func TestGCPSM_RegisteredInDefaultRegistry(t *testing.T) {
	reg := defaultRegistry(nil)
	_, ok := reg["gcp_sm"]
	require.True(t, ok, "gcp_sm must be registered in defaultRegistry")
}

func TestRestrictTenantSources_DropsGCPSM(t *testing.T) {
	got, _, reasons, err := RestrictTenantSources(
		json.RawMessage(`[{"source":{"type":"gcp_sm","project":"p","secret":"s"}}]`),
		nil,
	)
	require.NoError(t, err)
	require.JSONEq(t, `[]`, string(got))
	require.Equal(t, []string{`secrets[0].source uses disallowed source type "gcp_sm"`}, reasons)
}

type errTokenSource struct {
	err error
}

func (e errTokenSource) Token() (*oauth2.Token, error) {
	return nil, e.err
}

type rotatingSource struct {
	mu  sync.Mutex
	val string
}

func (s *rotatingSource) Name() string { return "rotating-keyfile" }

func (s *rotatingSource) Get(context.Context) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.val, nil
}

func (s *rotatingSource) set(v string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.val = v
}

func TestValidateGCPTokenURL(t *testing.T) {
	cases := []struct {
		name    string
		raw     string
		wantErr string
	}{
		{name: "empty uses library default", raw: ""},
		{name: "oauth2.googleapis.com", raw: "https://oauth2.googleapis.com/token"},
		{name: "accounts.google.com", raw: "https://accounts.google.com/o/oauth2/token"},
		{name: "explicit 443 port", raw: "https://oauth2.googleapis.com:443/token"},
		{name: "rejects http scheme", raw: "http://oauth2.googleapis.com/token", wantErr: "must use https"},
		{name: "rejects arbitrary host", raw: "https://evil.example/token", wantErr: "not an allowed Google token endpoint"},
		{name: "rejects non-443 port", raw: "https://oauth2.googleapis.com:8443/token", wantErr: "default HTTPS port"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := validateGCPTokenURL(tc.raw)
			if tc.wantErr != "" {
				require.Error(t, err)
				require.ErrorContains(t, err, tc.wantErr)
				return
			}
			require.NoError(t, err)
		})
	}
}

func TestGCPSMBuilder_RejectsCustomTokenURIByDefault(t *testing.T) {
	tokenSrv, calls := startFakeTokenServer(t, "should-not-mint")
	saJSON := generateTestServiceAccountJSON(t, tokenSrv.URL)

	b := newGCPSMBuilder(nil)
	b.readFile = func(string) ([]byte, error) { return saJSON, nil }

	src, err := b.Build(mustYAMLNode(t, `
type: gcp_sm
project: my-proj
secret: api-key
keyfile_path: /etc/iron-proxy/sa.json
`))
	require.NoError(t, err)

	_, err = src.Get(context.Background())
	require.Error(t, err)
	require.ErrorContains(t, err, "must use https")
	require.Equal(t, int64(0), calls.Load(), "custom token_uri must be rejected before dialing")
}

func TestGCPSMBuilder_NestedKeyfileRotation(t *testing.T) {
	tokenSrv1, calls1 := startFakeTokenServer(t, "token-v1")
	tokenSrv2, calls2 := startFakeTokenServer(t, "token-v2")
	saJSON1 := generateTestServiceAccountJSON(t, tokenSrv1.URL)
	saJSON2 := generateTestServiceAccountJSON(t, tokenSrv2.URL)

	var (
		mu       sync.Mutex
		gotAuths []string
	)
	smSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		gotAuths = append(gotAuths, r.Header.Get("Authorization"))
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(encodeGCPSMPayload("secret-val"))
	}))
	defer smSrv.Close()

	nested := &rotatingSource{val: string(saJSON1)}

	b := newGCPSMBuilder(nil)
	b.allowCustomTokenURL = true
	b.buildSource = func(yaml.Node) (secretSource, error) { return nested, nil }
	b.endpointFor = func(string) string { return smSrv.URL }

	src, err := b.Build(mustYAMLNode(t, `
type: gcp_sm
project: my-proj
secret: rotating-sa-secret
ttl: 1m
keyfile:
  type: env
  var: IGNORED_BY_STUB
`))
	require.NoError(t, err)

	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	cv := src.(*cachedValue)
	cv.now = func() time.Time { return now }

	// First fetch uses saJSON1.
	val, err := src.Get(context.Background())
	require.NoError(t, err)
	require.Equal(t, "secret-val", val)
	require.Equal(t, int64(1), calls1.Load())
	require.Equal(t, int64(0), calls2.Load())

	// Expire TTL without rotating keyfile -> reuses token source 1.
	now = now.Add(2 * time.Minute)
	val, err = src.Get(context.Background())
	require.NoError(t, err)
	require.Equal(t, "secret-val", val)
	require.Equal(t, int64(1), calls1.Load())
	require.Equal(t, int64(0), calls2.Load())

	// Rotate nested keyfile and expire TTL -> switches to token source 2.
	nested.set(string(saJSON2))
	now = now.Add(2 * time.Minute)
	val, err = src.Get(context.Background())
	require.NoError(t, err)
	require.Equal(t, "secret-val", val)
	require.Equal(t, int64(1), calls1.Load())
	require.Equal(t, int64(1), calls2.Load())

	mu.Lock()
	defer mu.Unlock()
	require.Equal(t, []string{"Bearer token-v1", "Bearer token-v1", "Bearer token-v2"}, gotAuths)
}
