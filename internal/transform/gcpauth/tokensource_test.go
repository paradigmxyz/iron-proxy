package gcpauth

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"golang.org/x/oauth2"
	"golang.org/x/oauth2/google"

	"github.com/ironsh/iron-proxy/internal/transform"
)

func TestValidateCredentialsProvider(t *testing.T) {
	cases := []struct {
		name      string
		yaml      string
		wantError string
	}{
		{
			name: "workload_identity without impersonation",
			yaml: `type: workload_identity`,
		},
		{
			name: "workload_identity with standard service account",
			yaml: `
type: workload_identity
impersonate_service_account: prowler@my-project.iam.gserviceaccount.com
`,
		},
		{
			name: "workload_identity with compute default service account",
			yaml: `
type: workload_identity
impersonate_service_account: 123456789-compute@developer.gserviceaccount.com
`,
		},
		{
			name: "workload_identity with appspot service account",
			yaml: `
type: workload_identity
impersonate_service_account: my-project@appspot.gserviceaccount.com
`,
		},
		{
			name:      "missing type",
			yaml:      `{}`,
			wantError: "credentials_provider.type is required",
		},
		{
			name:      "unsupported type",
			yaml:      `type: something_else`,
			wantError: `unsupported credentials_provider type "something_else"`,
		},
		{
			name: "impersonate_service_account not an email",
			yaml: `
type: workload_identity
impersonate_service_account: not-an-email
`,
			wantError: "invalid service account email",
		},
		{
			name: "impersonate_service_account path traversal",
			yaml: `
type: workload_identity
impersonate_service_account: ../evil@my-project.iam.gserviceaccount.com
`,
			wantError: "invalid service account email",
		},
		{
			name: "impersonate_service_account slash injection",
			yaml: `
type: workload_identity
impersonate_service_account: foo/bar@my-project.iam.gserviceaccount.com
`,
			wantError: "invalid service account email",
		},
		{
			name: "impersonate_service_account query injection",
			yaml: `
type: workload_identity
impersonate_service_account: sa@my-project.iam.gserviceaccount.com?alt=json
`,
			wantError: "invalid service account email",
		},
		{
			name: "impersonate_service_account colon injection",
			yaml: `
type: workload_identity
impersonate_service_account: sa@my-project.iam.gserviceaccount.com:generateIdToken
`,
			wantError: "invalid service account email",
		},
		{
			name: "impersonate_service_account whitespace",
			yaml: `
type: workload_identity
impersonate_service_account: "sa @my-project.iam.gserviceaccount.com"
`,
			wantError: "invalid service account email",
		},
		{
			name: "impersonate_service_account consecutive dots",
			yaml: `
type: workload_identity
impersonate_service_account: "a..b@my-project.iam.gserviceaccount.com"
`,
			wantError: "invalid service account email",
		},
		{
			name: "impersonate_service_account single label domain",
			yaml: `
type: workload_identity
impersonate_service_account: sa@localhost
`,
			wantError: "invalid service account email",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			node := yamlFromString(t, tc.yaml)
			err := validateCredentialsProvider(node)
			if tc.wantError == "" {
				require.NoError(t, err)
			} else {
				require.ErrorContains(t, err, tc.wantError)
			}
		})
	}
}

func TestBuildWorkloadIdentity_WithoutImpersonation(t *testing.T) {
	wantScopes := []string{"https://www.googleapis.com/auth/bigquery.readonly"}
	var gotScopes []string
	findCreds := func(_ context.Context, scopes ...string) (*google.Credentials, error) {
		gotScopes = append([]string(nil), scopes...)
		return &google.Credentials{
			TokenSource: oauth2.StaticTokenSource(&oauth2.Token{AccessToken: "adc-token", TokenType: "Bearer"}),
			JSON:        []byte(`{"client_email":"adc@my-project.iam.gserviceaccount.com"}`),
		}, nil
	}

	node := yamlFromString(t, `type: workload_identity`)
	ts, principal, err := buildWorkloadIdentityWith(context.Background(), node, wantScopes, findCreds, "https://unused.invalid", http.DefaultClient)
	require.NoError(t, err)
	require.Equal(t, wantScopes, gotScopes)
	require.Equal(t, "adc@my-project.iam.gserviceaccount.com", principal)

	tok, err := ts.Token()
	require.NoError(t, err)
	require.Equal(t, "adc-token", tok.AccessToken)
}

func TestBuildWorkloadIdentity_WithImpersonation(t *testing.T) {
	const (
		targetSA    = "prowler@my-project.iam.gserviceaccount.com"
		sourceToken = "source-adc-token"
		impToken    = "impersonated-access-token"
	)
	wantScopes := []string{"https://www.googleapis.com/auth/bigquery.readonly"}
	wantExpiry := time.Now().Add(time.Hour).UTC().Truncate(time.Second)

	var (
		calls       atomic.Int64
		gotMethod   string
		gotPath     string
		gotAuth     string
		gotCT       string
		gotReqBody  struct{ Scope []string }
		gotScopesMu sync.Mutex
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		body, err := io.ReadAll(r.Body)
		if err != nil {
			// Background handler cannot call require.NoError; fail with 500.
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		gotScopesMu.Lock()
		gotMethod = r.Method
		gotPath = r.URL.Path
		gotAuth = r.Header.Get("Authorization")
		gotCT = r.Header.Get("Content-Type")
		_ = json.Unmarshal(body, &gotReqBody) // checked by test assertions below
		gotScopesMu.Unlock()

		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"accessToken": impToken,
			"expireTime":  wantExpiry.Format(time.RFC3339),
		})
	}))
	t.Cleanup(srv.Close)

	var adcScopes []string
	findCreds := func(_ context.Context, scopes ...string) (*google.Credentials, error) {
		adcScopes = append([]string(nil), scopes...)
		return &google.Credentials{
			TokenSource: oauth2.StaticTokenSource(&oauth2.Token{AccessToken: sourceToken, TokenType: "Bearer"}),
		}, nil
	}

	node := yamlFromString(t, `
type: workload_identity
impersonate_service_account: `+targetSA+`
`)
	ts, principal, err := buildWorkloadIdentityWith(context.Background(), node, wantScopes, findCreds, srv.URL, srv.Client())
	require.NoError(t, err)
	require.Equal(t, []string{iamCredentialsScope}, adcScopes, "source ADC must request cloud-platform scope for IAM Credentials API")
	require.Equal(t, targetSA, principal)

	// Multiple calls should reuse the cached token.
	for i := 0; i < 3; i++ {
		tok, err := ts.Token()
		require.NoError(t, err)
		require.Equal(t, impToken, tok.AccessToken)
		require.Equal(t, "Bearer", tok.TokenType)
		require.Equal(t, wantExpiry, tok.Expiry)
	}
	require.Equal(t, int64(1), calls.Load(), "impersonated token should be cached by ReuseTokenSource")

	gotScopesMu.Lock()
	defer gotScopesMu.Unlock()
	require.Equal(t, http.MethodPost, gotMethod)
	require.Equal(t, "/v1/projects/-/serviceAccounts/"+targetSA+":generateAccessToken", gotPath)
	require.Equal(t, "Bearer "+sourceToken, gotAuth)
	require.Equal(t, "application/json", gotCT)
	require.Equal(t, wantScopes, gotReqBody.Scope)
}

func TestImpersonatedTokenSource_RefreshesExpiredToken(t *testing.T) {
	var calls atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		n := calls.Add(1)
		w.Header().Set("Content-Type", "application/json")
		expiry := time.Now().Add(-time.Minute).UTC()
		tok := "expired-token"
		if n > 1 {
			expiry = time.Now().Add(time.Hour).UTC()
			tok = "fresh-token"
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"accessToken": tok,
			"expireTime":  expiry.Format(time.RFC3339Nano),
		})
	}))
	t.Cleanup(srv.Close)

	ts := &impersonatedTokenSource{
		source:      oauth2.StaticTokenSource(&oauth2.Token{AccessToken: "src-tok"}),
		targetEmail: "prowler@my-project.iam.gserviceaccount.com",
		scopes:      []string{"https://www.googleapis.com/auth/cloud-platform"},
		endpoint:    srv.URL,
		httpClient:  srv.Client(),
	}

	tok1, err := ts.Token()
	require.NoError(t, err)
	require.Equal(t, "expired-token", tok1.AccessToken)

	tok2, err := ts.Token()
	require.NoError(t, err)
	require.Equal(t, "fresh-token", tok2.AccessToken)
	require.Equal(t, int64(2), calls.Load())
}

type errTokenSource struct{ err error }

func (e errTokenSource) Token() (*oauth2.Token, error) { return nil, e.err }

func TestImpersonatedTokenSource_Errors(t *testing.T) {
	const secretSourceTok = "super-secret-source-token"

	cases := []struct {
		name           string
		source         oauth2.TokenSource
		statusCode     int
		responseBody   string
		wantErr        string
		mustNotContain []string
	}{
		{
			name:    "source token error",
			source:  errTokenSource{err: errors.New("metadata server unavailable")},
			wantErr: "minting source GCP access token",
		},
		{
			name:    "empty source access token",
			source:  oauth2.StaticTokenSource(&oauth2.Token{}),
			wantErr: "empty access token",
		},
		{
			name:           "HTTP 403 with Google error status",
			source:         oauth2.StaticTokenSource(&oauth2.Token{AccessToken: secretSourceTok}),
			statusCode:     http.StatusForbidden,
			responseBody:   `{"error":{"code":403,"status":"PERMISSION_DENIED","message":"sensitive-detail-do-not-leak"}}`,
			wantErr:        "HTTP 403 (PERMISSION_DENIED)",
			mustNotContain: []string{"sensitive-detail-do-not-leak", secretSourceTok},
		},
		{
			name:           "HTTP 500 plain text body",
			source:         oauth2.StaticTokenSource(&oauth2.Token{AccessToken: secretSourceTok}),
			statusCode:     http.StatusInternalServerError,
			responseBody:   "internal backend trace with secret",
			wantErr:        "HTTP 500",
			mustNotContain: []string{"internal backend trace", secretSourceTok},
		},
		{
			name:         "invalid JSON response",
			source:       oauth2.StaticTokenSource(&oauth2.Token{AccessToken: secretSourceTok}),
			statusCode:   http.StatusOK,
			responseBody: "{not-json",
			wantErr:      "decoding IAM Credentials response",
		},
		{
			name:         "empty accessToken in response",
			source:       oauth2.StaticTokenSource(&oauth2.Token{AccessToken: secretSourceTok}),
			statusCode:   http.StatusOK,
			responseBody: `{"accessToken":"","expireTime":"2099-01-01T00:00:00Z"}`,
			wantErr:      "empty access token",
		},
		{
			name:         "invalid expireTime in response",
			source:       oauth2.StaticTokenSource(&oauth2.Token{AccessToken: secretSourceTok}),
			statusCode:   http.StatusOK,
			responseBody: `{"accessToken":"tok","expireTime":"not-a-timestamp"}`,
			wantErr:      "invalid expireTime",
		},
		{
			name:         "oversized response body",
			source:       oauth2.StaticTokenSource(&oauth2.Token{AccessToken: secretSourceTok}),
			statusCode:   http.StatusOK,
			responseBody: strings.Repeat("a", maxIAMCredentialsResponseBytes+16),
			wantErr:      "exceeded maximum size",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				if tc.statusCode != 0 {
					w.WriteHeader(tc.statusCode)
				}
				_, _ = io.WriteString(w, tc.responseBody)
			}))
			t.Cleanup(srv.Close)

			ts := &impersonatedTokenSource{
				source:      tc.source,
				targetEmail: "prowler@my-project.iam.gserviceaccount.com",
				scopes:      []string{"https://www.googleapis.com/auth/cloud-platform"},
				endpoint:    srv.URL,
				httpClient:  srv.Client(),
			}
			_, err := ts.Token()
			require.ErrorContains(t, err, tc.wantErr)
			for _, forbidden := range tc.mustNotContain {
				require.NotContains(t, err.Error(), forbidden)
			}
		})
	}
}

func TestImpersonatedTokenSource_ConcurrentAccess(t *testing.T) {
	var calls atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		calls.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"accessToken": "shared-impersonated-token",
			"expireTime":  time.Now().Add(time.Hour).UTC().Format(time.RFC3339),
		})
	}))
	t.Cleanup(srv.Close)

	ts := &impersonatedTokenSource{
		source:      oauth2.StaticTokenSource(&oauth2.Token{AccessToken: "src-tok"}),
		targetEmail: "prowler@my-project.iam.gserviceaccount.com",
		scopes:      []string{"https://www.googleapis.com/auth/cloud-platform"},
		endpoint:    srv.URL,
		httpClient:  srv.Client(),
	}

	const workers = 20
	var wg sync.WaitGroup
	errs := make(chan error, workers)
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			tok, err := ts.TokenContext(context.Background())
			if err != nil {
				errs <- err
				return
			}
			if tok.AccessToken != "shared-impersonated-token" {
				errs <- errors.New("unexpected token: " + tok.AccessToken)
			}
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		require.NoError(t, err)
	}
	require.Equal(t, int64(1), calls.Load())
}

func TestImpersonatedTokenSource_RespectsContextCancellation(t *testing.T) {
	t.Run("pre-canceled context skips source and HTTP call", func(t *testing.T) {
		var calls atomic.Int64
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			calls.Add(1)
			w.WriteHeader(http.StatusOK)
		}))
		t.Cleanup(srv.Close)

		ts := &impersonatedTokenSource{
			source:      errTokenSource{err: errors.New("source must not be called")},
			targetEmail: "prowler@my-project.iam.gserviceaccount.com",
			scopes:      []string{iamCredentialsScope},
			endpoint:    srv.URL,
			httpClient:  srv.Client(),
		}

		ctx, cancel := context.WithCancel(context.Background())
		cancel()

		_, err := ts.TokenContext(ctx)
		require.ErrorIs(t, err, context.Canceled)
		require.Equal(t, int64(0), calls.Load())
	})

	t.Run("in-flight IAM call aborts on context cancel and subsequent call succeeds", func(t *testing.T) {
		inFlight := make(chan struct{}, 1)
		release := make(chan struct{})
		var calls atomic.Int64
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if calls.Add(1) == 1 {
				inFlight <- struct{}{}
				select {
				case <-r.Context().Done():
				case <-release:
				}
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"accessToken": "recovered-token",
				"expireTime":  time.Now().Add(time.Hour).UTC().Format(time.RFC3339),
			})
		}))
		t.Cleanup(func() {
			close(release)
			srv.Close()
		})

		ts := &impersonatedTokenSource{
			source:      oauth2.StaticTokenSource(&oauth2.Token{AccessToken: "src-tok"}),
			targetEmail: "prowler@my-project.iam.gserviceaccount.com",
			scopes:      []string{iamCredentialsScope},
			endpoint:    srv.URL,
			httpClient:  srv.Client(),
		}

		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan error, 1)
		go func() {
			_, err := ts.TokenContext(ctx)
			done <- err
		}()

		<-inFlight
		cancel()

		err := <-done
		require.ErrorIs(t, err, context.Canceled)

		tok, err := ts.TokenContext(context.Background())
		require.NoError(t, err)
		require.Equal(t, "recovered-token", tok.AccessToken)
	})
}

type ctxBoundTokenSource struct {
	ctx context.Context
}

func (c *ctxBoundTokenSource) Token() (*oauth2.Token, error) {
	if err := c.ctx.Err(); err != nil {
		return nil, err
	}
	return &oauth2.Token{AccessToken: "live-src-token", TokenType: "Bearer"}, nil
}

func TestBuildWorkloadIdentity_ImpersonationRefreshSurvivesFirstRequestCancel(t *testing.T) {
	var calls atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		n := calls.Add(1)
		w.Header().Set("Content-Type", "application/json")
		expiry := time.Now().Add(-time.Minute).UTC()
		tok := "first-expired-token"
		if n > 1 {
			expiry = time.Now().Add(time.Hour).UTC()
			tok = "second-fresh-token"
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"accessToken": tok,
			"expireTime":  expiry.Format(time.RFC3339),
		})
	}))
	t.Cleanup(srv.Close)

	findCreds := func(adcCtx context.Context, _ ...string) (*google.Credentials, error) {
		return &google.Credentials{
			TokenSource: &ctxBoundTokenSource{ctx: adcCtx},
		}, nil
	}

	firstReqCtx, cancelFirstReq := context.WithCancel(context.Background())
	node := yamlFromString(t, `
type: workload_identity
impersonate_service_account: prowler@my-project.iam.gserviceaccount.com
`)
	ts, _, err := buildWorkloadIdentityWith(firstReqCtx, node, []string{iamCredentialsScope}, findCreds, srv.URL, srv.Client())
	require.NoError(t, err)

	cts, ok := ts.(contextTokenSource)
	require.True(t, ok)

	tok1, err := cts.TokenContext(firstReqCtx)
	require.NoError(t, err)
	require.Equal(t, "first-expired-token", tok1.AccessToken)

	// Simulate the first request completing and canceling its context.
	cancelFirstReq()

	// Subsequent refresh with a live request context must still succeed.
	tok2, err := cts.TokenContext(context.Background())
	require.NoError(t, err)
	require.Equal(t, "second-fresh-token", tok2.AccessToken)
	require.Equal(t, int64(2), calls.Load())
}

func TestBuildWorkloadIdentity_ImpersonationUsesOutboundDialer(t *testing.T) {
	var dialCalled atomic.Bool
	transform.SetOutboundDialer(func(_ context.Context, _, _ string) (net.Conn, error) {
		dialCalled.Store(true)
		return nil, errors.New("blocked by outbound dialer")
	})
	t.Cleanup(func() { transform.SetOutboundDialer(nil) })

	findCreds := func(_ context.Context, _ ...string) (*google.Credentials, error) {
		return &google.Credentials{
			TokenSource: oauth2.StaticTokenSource(&oauth2.Token{AccessToken: "src-tok"}),
		}, nil
	}

	node := yamlFromString(t, `
type: workload_identity
impersonate_service_account: prowler@my-project.iam.gserviceaccount.com
`)
	ts, _, err := buildWorkloadIdentityWith(context.Background(), node, []string{iamCredentialsScope}, findCreds, "https://iamcredentials.googleapis.com", outboundHTTPClient())
	require.NoError(t, err)

	_, err = ts.Token()
	require.ErrorContains(t, err, "blocked by outbound dialer")
	require.True(t, dialCalled.Load(), "impersonation HTTP call must use the installed outbound dialer")
}
