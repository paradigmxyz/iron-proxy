package gcpauth

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"time"

	"golang.org/x/oauth2"
	"golang.org/x/oauth2/google"
	"gopkg.in/yaml.v3"
)

// tokenSourceBuilder turns a credentials_provider node into a token source
// plus a best-effort principal identifier (email / unique id) for audit logs.
type tokenSourceBuilder func(ctx context.Context, node yaml.Node, scopes []string, logger *slog.Logger) (oauth2.TokenSource, string, error)

type providerTypeHint struct {
	Type string `yaml:"type"`
}

// Credential provider kinds and IAM Credentials API constants.
const (
	providerWorkloadIdentity       = "workload_identity"
	iamCredentialsScope            = "https://www.googleapis.com/auth/cloud-platform"
	defaultIAMCredentialsEndpoint  = "https://iamcredentials.googleapis.com"
	impersonationHTTPTimeout       = 30 * time.Second
	maxIAMCredentialsResponseBytes = 1 << 20 // 1 MiB
)

// serviceAccountEmailRe matches standard GCP service account email addresses
// (e.g. name@project.iam.gserviceaccount.com) and rejects path separators,
// query/fragment characters, colons, whitespace, and leading dots.
var (
	serviceAccountEmailRe = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]*@[a-zA-Z0-9-]+(\.[a-zA-Z0-9-]+)+$`)
	googleErrorStatusRe   = regexp.MustCompile(`^[A-Z_]{1,64}$`)
)

// BuildTokenSource dispatches a credentials_provider node through the default
// registry. Mirrors secrets.BuildSource.
func BuildTokenSource(ctx context.Context, node yaml.Node, scopes []string, logger *slog.Logger) (oauth2.TokenSource, string, error) {
	var hint providerTypeHint
	if err := node.Decode(&hint); err != nil {
		return nil, "", fmt.Errorf("parsing credentials_provider type: %w", err)
	}
	if hint.Type == "" {
		return nil, "", fmt.Errorf("credentials_provider.type is required")
	}
	builder, ok := defaultTokenSourceRegistry()[hint.Type]
	if !ok {
		return nil, "", fmt.Errorf("unsupported credentials_provider type %q", hint.Type)
	}
	return builder(ctx, node, scopes, logger)
}

func validateCredentialsProvider(node yaml.Node) error {
	var hint providerTypeHint
	if err := node.Decode(&hint); err != nil {
		return fmt.Errorf("parsing credentials_provider type: %w", err)
	}
	if hint.Type == "" {
		return fmt.Errorf("credentials_provider.type is required")
	}
	switch hint.Type {
	case providerWorkloadIdentity:
		var cfg workloadIdentityConfig
		if err := node.Decode(&cfg); err != nil {
			return fmt.Errorf("parsing workload_identity provider: %w", err)
		}
		if cfg.ImpersonateServiceAccount != "" {
			if err := validateServiceAccountEmail(cfg.ImpersonateServiceAccount); err != nil {
				return fmt.Errorf("credentials_provider.impersonate_service_account: %w", err)
			}
		}
		return nil
	default:
		return fmt.Errorf("unsupported credentials_provider type %q", hint.Type)
	}
}

func validateServiceAccountEmail(email string) error {
	if strings.Contains(email, "..") || !serviceAccountEmailRe.MatchString(email) {
		return fmt.Errorf("invalid service account email %q", email)
	}
	return nil
}

func defaultTokenSourceRegistry() map[string]tokenSourceBuilder {
	return map[string]tokenSourceBuilder{
		providerWorkloadIdentity: buildWorkloadIdentity,
	}
}

type workloadIdentityConfig struct {
	Type                      string `yaml:"type"`
	ImpersonateServiceAccount string `yaml:"impersonate_service_account,omitempty"`
}

// buildWorkloadIdentity defers to Google Application Default Credentials,
// which resolves GKE Workload Identity (metadata server),
// GOOGLE_APPLICATION_CREDENTIALS keyfiles, Workload Identity Federation
// external_account JSON, and gcloud user credentials.
//
// When impersonate_service_account is set, ADC is used as the source identity
// to mint short-lived access tokens for the target service account via the
// IAM Credentials API (projects.serviceAccounts.generateAccessToken).
func buildWorkloadIdentity(ctx context.Context, node yaml.Node, scopes []string, _ *slog.Logger) (oauth2.TokenSource, string, error) {
	return buildWorkloadIdentityWith(ctx, node, scopes, google.FindDefaultCredentials, defaultIAMCredentialsEndpoint, outboundHTTPClient())
}

type defaultCredentialsFunc func(ctx context.Context, scopes ...string) (*google.Credentials, error)

func buildWorkloadIdentityWith(
	ctx context.Context,
	node yaml.Node,
	scopes []string,
	findDefaultCreds defaultCredentialsFunc,
	iamEndpoint string,
	httpClient *http.Client,
) (oauth2.TokenSource, string, error) {
	var cfg workloadIdentityConfig
	if err := node.Decode(&cfg); err != nil {
		return nil, "", fmt.Errorf("parsing workload_identity provider: %w", err)
	}
	if cfg.ImpersonateServiceAccount != "" {
		if err := validateServiceAccountEmail(cfg.ImpersonateServiceAccount); err != nil {
			return nil, "", fmt.Errorf("credentials_provider.impersonate_service_account: %w", err)
		}
	}

	if err := ctx.Err(); err != nil {
		return nil, "", err
	}

	// Use a lifecycle context (not the first request's context) for ADC so
	// file-backed token sources retained across requests do not fail future
	// refreshes once the first request completes.
	adcCtx := withOutboundHTTPClient(context.Background())
	adcScopes := scopes
	if cfg.ImpersonateServiceAccount != "" {
		// Source credentials must be able to call iamcredentials.googleapis.com;
		// the configured scopes are requested on the impersonated token instead.
		adcScopes = []string{iamCredentialsScope}
	}

	creds, err := findDefaultCreds(adcCtx, adcScopes...)
	if err != nil {
		return nil, "", fmt.Errorf("loading GCP default credentials: %w", err)
	}
	if creds == nil || creds.TokenSource == nil {
		return nil, "", fmt.Errorf("GCP default credentials returned no token source")
	}

	if cfg.ImpersonateServiceAccount != "" {
		ts := &impersonatedTokenSource{
			source:      creds.TokenSource,
			targetEmail: cfg.ImpersonateServiceAccount,
			scopes:      append([]string(nil), scopes...),
			endpoint:    strings.TrimRight(iamEndpoint, "/"),
			httpClient:  httpClient,
		}
		return ts, cfg.ImpersonateServiceAccount, nil
	}

	principal := principalFromCredentialsJSON(creds.JSON)
	return creds.TokenSource, principal, nil
}

// contextTokenSource is an optional extension to oauth2.TokenSource that
// honors caller context cancellation during token minting.
type contextTokenSource interface {
	TokenContext(ctx context.Context) (*oauth2.Token, error)
}

// impersonatedTokenSource mints and caches short-lived OAuth2 access tokens
// for targetEmail by calling the GCP IAM Credentials generateAccessToken API
// authenticated with source. Safe for concurrent use.
type impersonatedTokenSource struct {
	source      oauth2.TokenSource
	targetEmail string
	scopes      []string
	endpoint    string
	httpClient  *http.Client

	mu     sync.Mutex
	cached *oauth2.Token
}

func (s *impersonatedTokenSource) Token() (*oauth2.Token, error) {
	return s.TokenContext(context.Background())
}

func (s *impersonatedTokenSource) TokenContext(ctx context.Context) (*oauth2.Token, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	if s.cached.Valid() {
		return s.cached, nil
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	var (
		srcTok *oauth2.Token
		err    error
	)
	if cts, ok := s.source.(contextTokenSource); ok {
		srcTok, err = cts.TokenContext(ctx)
	} else {
		srcTok, err = s.source.Token()
	}
	if err != nil {
		return nil, fmt.Errorf("minting source GCP access token for impersonation: %w", err)
	}
	if srcTok == nil || srcTok.AccessToken == "" {
		return nil, fmt.Errorf("source GCP token source returned empty access token")
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	payload, err := json.Marshal(struct {
		Scope []string `json:"scope"`
	}{
		Scope: s.scopes,
	})
	if err != nil {
		return nil, fmt.Errorf("encoding IAM Credentials request: %w", err)
	}

	reqURL := fmt.Sprintf("%s/v1/projects/-/serviceAccounts/%s:generateAccessToken", s.endpoint, url.PathEscape(s.targetEmail))
	reqCtx, cancel := context.WithTimeout(ctx, impersonationHTTPTimeout)
	defer cancel()

	req, err := http.NewRequestWithContext(reqCtx, http.MethodPost, reqURL, bytes.NewReader(payload))
	if err != nil {
		return nil, fmt.Errorf("building IAM Credentials request for %q: %w", s.targetEmail, err)
	}
	req.Header.Set("Authorization", "Bearer "+srcTok.AccessToken)
	req.Header.Set("Content-Type", "application/json")

	client := s.httpClient
	if client == nil {
		client = http.DefaultClient
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("impersonating GCP service account %q: %w", s.targetEmail, err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxIAMCredentialsResponseBytes+1))
	if err != nil {
		return nil, fmt.Errorf("reading IAM Credentials response for %q: %w", s.targetEmail, err)
	}
	if len(body) > maxIAMCredentialsResponseBytes {
		return nil, fmt.Errorf("impersonating GCP service account %q: IAM Credentials API response exceeded maximum size", s.targetEmail)
	}

	if resp.StatusCode != http.StatusOK {
		if status := googleErrorStatus(body); status != "" {
			return nil, fmt.Errorf("impersonating GCP service account %q: IAM Credentials API returned HTTP %d (%s)", s.targetEmail, resp.StatusCode, status)
		}
		return nil, fmt.Errorf("impersonating GCP service account %q: IAM Credentials API returned HTTP %d", s.targetEmail, resp.StatusCode)
	}

	var respBody struct {
		AccessToken string `json:"accessToken"`
		ExpireTime  string `json:"expireTime"`
	}
	if err := json.Unmarshal(body, &respBody); err != nil {
		return nil, fmt.Errorf("decoding IAM Credentials response for %q: %w", s.targetEmail, err)
	}
	if respBody.AccessToken == "" {
		return nil, fmt.Errorf("impersonating GCP service account %q: IAM Credentials API returned empty access token", s.targetEmail)
	}
	expiry, err := time.Parse(time.RFC3339Nano, respBody.ExpireTime)
	if err != nil {
		return nil, fmt.Errorf("impersonating GCP service account %q: invalid expireTime in IAM Credentials response: %w", s.targetEmail, err)
	}

	tok := &oauth2.Token{
		AccessToken: respBody.AccessToken,
		TokenType:   "Bearer",
		Expiry:      expiry,
	}
	s.cached = tok
	return tok, nil
}

// googleErrorStatus extracts the canonical Google API error status code
// (e.g. PERMISSION_DENIED) from an error response body without exposing raw
// response text.
func googleErrorStatus(body []byte) string {
	var errResp struct {
		Error struct {
			Status string `json:"status"`
		} `json:"error"`
	}
	if err := json.Unmarshal(body, &errResp); err != nil {
		return ""
	}
	if !googleErrorStatusRe.MatchString(errResp.Error.Status) {
		return ""
	}
	return errResp.Error.Status
}

// principalFromCredentialsJSON returns a human-readable identifier from a
// credentials JSON blob, or "" if none is present (metadata-server creds).
func principalFromCredentialsJSON(raw []byte) string {
	if len(raw) == 0 {
		return ""
	}
	var meta struct {
		ClientEmail                    string `json:"client_email"`
		ServiceAccountImpersonationURL string `json:"service_account_impersonation_url"`
	}
	if err := json.Unmarshal(raw, &meta); err != nil {
		return ""
	}
	if meta.ClientEmail != "" {
		return meta.ClientEmail
	}
	return meta.ServiceAccountImpersonationURL
}
