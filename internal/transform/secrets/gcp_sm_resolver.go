package secrets

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
	"sync"

	"golang.org/x/oauth2"
	"golang.org/x/oauth2/google"
	"gopkg.in/yaml.v3"

	"github.com/ironsh/iron-proxy/internal/transform"
)

const (
	gcpSMScope                 = "https://www.googleapis.com/auth/cloud-platform"
	gcpSMGlobalEndpoint        = "https://secretmanager.googleapis.com"
	gcpProviderWorkloadID      = "workload_identity"
	maxGCPSMResponseBytes      = 2 << 20 // 2 MiB (GCP Secret Manager max secret size is 64 KiB)
	maxGCPSMErrorResponseBytes = 4 << 10 // 4 KiB
)

var (
	crc32cTable   = crc32.MakeTable(crc32.Castagnoli)
	gcpProjectRe  = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9.:-]*$`)
	gcpSecretIDRe = regexp.MustCompile(`^[a-zA-Z0-9_-]+$`)
	gcpVersionRe  = regexp.MustCompile(`^[a-zA-Z0-9_-]+$`)
	gcpLocationRe = regexp.MustCompile(`^[a-z]+-[a-z]+[0-9]+$`)

	gcpKnownStatuses = map[string]bool{
		"CANCELLED":           true,
		"UNKNOWN":             true,
		"INVALID_ARGUMENT":    true,
		"DEADLINE_EXCEEDED":   true,
		"NOT_FOUND":           true,
		"ALREADY_EXISTS":      true,
		"PERMISSION_DENIED":   true,
		"UNAUTHENTICATED":     true,
		"RESOURCE_EXHAUSTED":  true,
		"FAILED_PRECONDITION": true,
		"ABORTED":             true,
		"OUT_OF_RANGE":        true,
		"UNIMPLEMENTED":       true,
		"INTERNAL":            true,
		"UNAVAILABLE":         true,
		"DATA_LOSS":           true,
	}

	oauthKnownErrorCodes = map[string]bool{
		"invalid_request":         true,
		"invalid_client":          true,
		"invalid_grant":           true,
		"unauthorized_client":     true,
		"unsupported_grant_type":  true,
		"invalid_scope":           true,
		"access_denied":           true,
		"server_error":            true,
		"temporarily_unavailable": true,
	}
)

// gcpSMBuilder reads secrets from Google Cloud Secret Manager via its REST API.
// Authentication supports both service account JSON keyfiles (via keyfile_path
// or a nested keyfile secret source) and Workload Identity / Application
// Default Credentials (explicit credentials_provider: workload_identity or
// default when no credential option is configured).
type gcpSMBuilder struct {
	logger              *slog.Logger
	readFile            func(string) ([]byte, error)
	buildSource         func(yaml.Node) (secretSource, error)
	defaultCredentials  func(ctx context.Context, scopes ...string) (*google.Credentials, error)
	endpointFor         func(location string) string
	allowCustomTokenURL bool

	mu           sync.Mutex
	httpClient   *http.Client
	tokenSources map[string]oauth2.TokenSource
}

type gcpSMConfig struct {
	Type                string    `yaml:"type"`
	Project             string    `yaml:"project,omitempty"`
	Location            string    `yaml:"location,omitempty"`
	Secret              string    `yaml:"secret"`
	Version             string    `yaml:"version,omitempty"`
	KeyfilePath         string    `yaml:"keyfile_path,omitempty"`
	Keyfile             yaml.Node `yaml:"keyfile,omitempty"`
	CredentialsProvider yaml.Node `yaml:"credentials_provider,omitempty"`
	TTL                 string    `yaml:"ttl,omitempty"`
	FailureTTL          string    `yaml:"failure_ttl,omitempty"`
}

type gcpCredentialsProviderConfig struct {
	Type string `yaml:"type"`
}

func newGCPSMBuilder(logger *slog.Logger) *gcpSMBuilder {
	return &gcpSMBuilder{
		logger:   logger,
		readFile: os.ReadFile,
		buildSource: func(node yaml.Node) (secretSource, error) {
			return BuildSource(node, logger)
		},
		defaultCredentials: google.FindDefaultCredentials,
		tokenSources:       make(map[string]oauth2.TokenSource),
	}
}

func (r *gcpSMBuilder) Build(raw yaml.Node) (secretSource, error) {
	var cfg gcpSMConfig
	if err := raw.Decode(&cfg); err != nil {
		return nil, fmt.Errorf("parsing gcp_sm source config: %w", err)
	}

	resourceName, location, err := resolveGCPSMSecret(cfg)
	if err != nil {
		return nil, fmt.Errorf("gcp_sm source: %w", err)
	}

	getTokenSource, err := r.buildTokenSourceLoader(cfg)
	if err != nil {
		return nil, fmt.Errorf("gcp_sm source: %w", err)
	}

	return buildLazySource(resourceName, cfg.TTL, cfg.FailureTTL, r.logger, func(ctx context.Context) (string, error) {
		return r.fetchSecret(ctx, resourceName, location, getTokenSource)
	})
}

func (r *gcpSMBuilder) buildTokenSourceLoader(cfg gcpSMConfig) (func(context.Context) (oauth2.TokenSource, error), error) {
	hasPath := cfg.KeyfilePath != ""
	hasNested := cfg.Keyfile.Kind != 0
	hasProvider := cfg.CredentialsProvider.Kind != 0

	authCount := 0
	for _, b := range []bool{hasPath, hasNested, hasProvider} {
		if b {
			authCount++
		}
	}
	if authCount > 1 {
		return nil, fmt.Errorf("at most one of \"keyfile_path\", \"keyfile\", or \"credentials_provider\" may be set")
	}

	if hasProvider {
		var provider gcpCredentialsProviderConfig
		if err := cfg.CredentialsProvider.Decode(&provider); err != nil {
			return nil, fmt.Errorf("parsing credentials_provider: %w", err)
		}
		if provider.Type == "" {
			return nil, fmt.Errorf("credentials_provider.type is required")
		}
		if provider.Type != gcpProviderWorkloadID {
			return nil, fmt.Errorf("unsupported credentials_provider type %q", provider.Type)
		}
	}

	switch {
	case hasPath:
		path := cfg.KeyfilePath
		cacheKey := "keyfile_path:" + path
		return func(context.Context) (oauth2.TokenSource, error) {
			return r.cachedTokenSource(cacheKey, func() (oauth2.TokenSource, error) {
				data, err := r.readFile(path)
				if err != nil {
					return nil, fmt.Errorf("reading GCP service account keyfile %q: %w", path, err)
				}
				return r.tokenSourceFromKeyfile(data)
			})
		}, nil
	case hasNested:
		nested, err := r.buildSource(cfg.Keyfile)
		if err != nil {
			return nil, fmt.Errorf("building keyfile source: %w", err)
		}
		var (
			mu      sync.Mutex
			ts      oauth2.TokenSource
			keyHash [32]byte
		)
		return func(ctx context.Context) (oauth2.TokenSource, error) {
			val, err := nested.Get(ctx)
			if err != nil {
				return nil, fmt.Errorf("loading GCP service account keyfile from %q: %w", nested.Name(), err)
			}
			hash := sha256.Sum256([]byte(val))
			mu.Lock()
			defer mu.Unlock()
			if ts != nil && hash == keyHash {
				return ts, nil
			}
			loaded, err := r.tokenSourceFromKeyfile([]byte(val))
			if err != nil {
				return nil, err
			}
			ts = loaded
			keyHash = hash
			return ts, nil
		}, nil
	default:
		return func(context.Context) (oauth2.TokenSource, error) {
			return r.cachedTokenSource(gcpProviderWorkloadID, func() (oauth2.TokenSource, error) {
				creds, err := r.defaultCredentials(gcpOutboundOAuthContext(), gcpSMScope)
				if err != nil {
					return nil, fmt.Errorf("loading GCP default credentials: %w", err)
				}
				if creds == nil || creds.TokenSource == nil {
					return nil, fmt.Errorf("GCP default credentials returned no token source")
				}
				return creds.TokenSource, nil
			})
		}, nil
	}
}

func (r *gcpSMBuilder) cachedTokenSource(key string, create func() (oauth2.TokenSource, error)) (oauth2.TokenSource, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if ts, ok := r.tokenSources[key]; ok {
		return ts, nil
	}
	ts, err := create()
	if err != nil {
		return nil, err
	}
	r.tokenSources[key] = ts
	return ts, nil
}

func (r *gcpSMBuilder) client() *http.Client {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.httpClient == nil {
		r.httpClient = &http.Client{Transport: transform.NewOutboundTransport()}
	}
	return r.httpClient
}

func (r *gcpSMBuilder) endpoint(location string) string {
	if r.endpointFor != nil {
		return strings.TrimRight(r.endpointFor(location), "/")
	}
	if location != "" {
		return fmt.Sprintf("https://secretmanager.%s.rep.googleapis.com", location)
	}
	return gcpSMGlobalEndpoint
}

func (r *gcpSMBuilder) fetchSecret(
	ctx context.Context,
	resourceName, location string,
	getTokenSource func(context.Context) (oauth2.TokenSource, error),
) (string, error) {
	ts, err := getTokenSource(ctx)
	if err != nil {
		return "", fmt.Errorf("initializing GCP Secret Manager credentials: %w", err)
	}
	tok, err := ts.Token()
	if err != nil {
		return "", fmt.Errorf("minting GCP access token for %q: %s", resourceName, sanitizeOAuthTokenError(err))
	}
	if tok.AccessToken == "" {
		return "", fmt.Errorf("GCP token source returned empty access token for %q", resourceName)
	}

	reqURL := r.endpoint(location) + "/v1/" + resourceName + ":access"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, reqURL, nil)
	if err != nil {
		return "", fmt.Errorf("building GCP Secret Manager request for %q: %w", resourceName, err)
	}
	req.Header.Set("Authorization", "Bearer "+tok.AccessToken)

	resp, err := r.client().Do(req)
	if err != nil {
		return "", fmt.Errorf("fetching GCP secret %q: %w", resourceName, err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return "", parseGCPSMAPIError(resourceName, resp)
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxGCPSMResponseBytes+1))
	if err != nil {
		return "", fmt.Errorf("reading GCP secret %q response: %w", resourceName, err)
	}
	if len(body) > maxGCPSMResponseBytes {
		return "", fmt.Errorf("GCP secret %q response exceeded maximum size", resourceName)
	}

	var accessResp struct {
		Payload *struct {
			Data       string          `json:"data"`
			DataCRC32C json.RawMessage `json:"dataCrc32c"`
		} `json:"payload"`
	}
	if err := json.Unmarshal(body, &accessResp); err != nil {
		return "", fmt.Errorf("decoding GCP secret %q response: invalid JSON", resourceName)
	}
	if accessResp.Payload == nil {
		return "", fmt.Errorf("GCP secret %q resolved without payload", resourceName)
	}

	decoded, err := base64.StdEncoding.DecodeString(accessResp.Payload.Data)
	if err != nil {
		return "", fmt.Errorf("decoding GCP secret %q payload: invalid base64", resourceName)
	}

	wantCRC, hasCRC, err := parseCRC32C(accessResp.Payload.DataCRC32C)
	if err != nil {
		return "", fmt.Errorf("parsing GCP secret %q checksum: %w", resourceName, err)
	}
	if hasCRC {
		gotCRC := int64(crc32.Checksum(decoded, crc32cTable))
		if gotCRC != wantCRC {
			return "", fmt.Errorf("GCP secret %q failed CRC32C integrity check", resourceName)
		}
	}

	if len(decoded) == 0 {
		return "", fmt.Errorf("GCP secret %q resolved to empty value", resourceName)
	}
	return string(decoded), nil
}

func (r *gcpSMBuilder) tokenSourceFromKeyfile(keyJSON []byte) (oauth2.TokenSource, error) {
	cfg, err := google.JWTConfigFromJSON(keyJSON, gcpSMScope)
	if err != nil {
		return nil, fmt.Errorf("parsing GCP service account keyfile: %w", err)
	}
	if !r.allowCustomTokenURL {
		if err := validateGCPTokenURL(cfg.TokenURL); err != nil {
			return nil, err
		}
	}
	return cfg.TokenSource(gcpOutboundOAuthContext()), nil
}

func validateGCPTokenURL(raw string) error {
	if raw == "" {
		return nil
	}
	u, err := url.Parse(raw)
	if err != nil {
		return fmt.Errorf("invalid GCP service account token_uri: %w", err)
	}
	if u.Scheme != "https" {
		return fmt.Errorf("GCP service account token_uri must use https")
	}
	host := strings.ToLower(u.Hostname())
	if host != "oauth2.googleapis.com" && host != "accounts.google.com" {
		return fmt.Errorf("GCP service account token_uri host %q is not an allowed Google token endpoint", host)
	}
	if u.Port() != "" && u.Port() != "443" {
		return fmt.Errorf("GCP service account token_uri must use default HTTPS port")
	}
	return nil
}

// sanitizeOAuthTokenError strips raw response bodies from oauth2.RetrieveError
// so backend-provided text cannot leak into logs or error strings.
func sanitizeOAuthTokenError(err error) string {
	var re *oauth2.RetrieveError
	if errors.As(err, &re) {
		switch {
		case oauthKnownErrorCodes[re.ErrorCode]:
			return re.ErrorCode
		case re.Response != nil:
			return fmt.Sprintf("token endpoint returned HTTP %d", re.Response.StatusCode)
		default:
			return "token endpoint error"
		}
	}
	return err.Error()
}

// gcpOutboundOAuthContext returns a long-lived background context carrying an
// outbound HTTP client with fetchTimeout. TokenSource retains this context for
// future token refreshes, so it must not be tied to a single fetch's deadline.
func gcpOutboundOAuthContext() context.Context {
	client := &http.Client{
		Transport: transform.NewOutboundTransport(),
		Timeout:   fetchTimeout,
	}
	return context.WithValue(context.Background(), oauth2.HTTPClient, client)
}

func resolveGCPSMSecret(cfg gcpSMConfig) (resourceName, location string, err error) {
	if cfg.Secret == "" {
		return "", "", fmt.Errorf("requires \"secret\" field")
	}

	var project, secretID, version string

	if strings.HasPrefix(cfg.Secret, "projects/") {
		if cfg.Project != "" {
			return "", "", fmt.Errorf("\"project\" cannot be combined with a full resource name in \"secret\"")
		}
		if cfg.Location != "" {
			return "", "", fmt.Errorf("\"location\" cannot be combined with a full resource name in \"secret\"")
		}

		parts := strings.Split(cfg.Secret, "/")
		switch {
		case len(parts) == 4 && parts[0] == "projects" && parts[2] == "secrets":
			project, secretID = parts[1], parts[3]
			version = cfg.Version
		case len(parts) == 6 && parts[0] == "projects" && parts[2] == "secrets" && parts[4] == "versions":
			if cfg.Version != "" {
				return "", "", fmt.Errorf("\"version\" cannot be combined with a versioned resource name in \"secret\"")
			}
			project, secretID, version = parts[1], parts[3], parts[5]
		case len(parts) == 6 && parts[0] == "projects" && parts[2] == "locations" && parts[4] == "secrets":
			project, location, secretID = parts[1], parts[3], parts[5]
			version = cfg.Version
		case len(parts) == 8 && parts[0] == "projects" && parts[2] == "locations" && parts[4] == "secrets" && parts[6] == "versions":
			if cfg.Version != "" {
				return "", "", fmt.Errorf("\"version\" cannot be combined with a versioned resource name in \"secret\"")
			}
			project, location, secretID, version = parts[1], parts[3], parts[5], parts[7]
		default:
			return "", "", fmt.Errorf("invalid secret resource name %q", cfg.Secret)
		}
	} else {
		if cfg.Project == "" {
			return "", "", fmt.Errorf("requires \"project\" field when \"secret\" is not a full resource name")
		}
		project = cfg.Project
		location = cfg.Location
		secretID = cfg.Secret
		version = cfg.Version
	}

	if version == "" {
		version = "latest"
	}

	if !gcpProjectRe.MatchString(project) || strings.Contains(project, "..") {
		return "", "", fmt.Errorf("invalid GCP project %q", project)
	}
	if location != "" && !gcpLocationRe.MatchString(location) {
		return "", "", fmt.Errorf("invalid GCP location %q", location)
	}
	if !gcpSecretIDRe.MatchString(secretID) {
		return "", "", fmt.Errorf("invalid GCP secret name %q", secretID)
	}
	if !gcpVersionRe.MatchString(version) {
		return "", "", fmt.Errorf("invalid GCP secret version %q", version)
	}

	if location != "" {
		return fmt.Sprintf("projects/%s/locations/%s/secrets/%s/versions/%s", project, location, secretID, version), location, nil
	}
	return fmt.Sprintf("projects/%s/secrets/%s/versions/%s", project, secretID, version), "", nil
}

func parseCRC32C(raw json.RawMessage) (int64, bool, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return 0, false, nil
	}
	if trimmed[0] == '"' {
		var s string
		if err := json.Unmarshal(trimmed, &s); err != nil {
			return 0, false, err
		}
		if s == "" {
			return 0, false, nil
		}
		v, err := strconv.ParseInt(s, 10, 64)
		return v, true, err
	}
	v, err := strconv.ParseInt(string(trimmed), 10, 64)
	return v, true, err
}

func parseGCPSMAPIError(resourceName string, resp *http.Response) error {
	body, _ := io.ReadAll(io.LimitReader(resp.Body, maxGCPSMErrorResponseBytes)) // best-effort diagnostic body on HTTP error
	var apiErr struct {
		Error struct {
			Status string `json:"status"`
		} `json:"error"`
	}
	if err := json.Unmarshal(body, &apiErr); err == nil && gcpKnownStatuses[apiErr.Error.Status] {
		return fmt.Errorf("fetching GCP secret %q: API returned HTTP %d (%s)", resourceName, resp.StatusCode, apiErr.Error.Status)
	}
	return fmt.Errorf("fetching GCP secret %q: API returned HTTP %d", resourceName, resp.StatusCode)
}
