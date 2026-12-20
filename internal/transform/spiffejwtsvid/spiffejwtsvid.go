// Package spiffejwtsvid implements a transform that attaches the calling
// workload's SPIFFE JWT-SVID to matching requests.
//
// The workload (for example a sandboxed Kubernetes pod or Kata guest) never
// holds the SVID. iron-proxy, outside the workload, maps the connection's
// source IP to exactly one running Kubernetes pod, then asks the local SPIRE
// agent's Delegated Identity API (admin socket) for a JWT-SVID issued to that
// pod's registration entry, selected by `k8s:pod-uid:<uid>`. Any
// client-supplied copy of the header is removed on every request, matching or
// not, so a workload cannot forge an identity.
//
// The proxy must be listed in the SPIRE agent's `authorized_delegates`.
//
// Like all header-injecting transforms, injection requires MITM mode.
package spiffejwtsvid

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	delegatedidentityv1 "github.com/spiffe/spire-api-sdk/proto/spire/api/agent/delegatedidentity/v1"
	"github.com/spiffe/spire-api-sdk/proto/spire/api/types"
	"golang.org/x/net/http/httpguts"
	"golang.org/x/sync/singleflight"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/status"
	"gopkg.in/yaml.v3"

	"github.com/ironsh/iron-proxy/internal/hostmatch"
	"github.com/ironsh/iron-proxy/internal/transform"
)

const (
	name                = "spiffe_jwt_svid"
	defaultHeader       = "X-Spiffe-Jwt-Svid"
	defaultPodCacheTTL  = 2 * time.Second
	defaultFetchTimeout = 5 * time.Second
	defaultPollInterval = 500 * time.Millisecond
	maxSVIDCacheEntries = 4096
)

func init() {
	transform.Register(name, factory)
}

type config struct {
	AdminSocket string        `yaml:"admin_socket"`
	Header      string        `yaml:"header,omitempty"`
	TrustDomain string        `yaml:"trust_domain"`
	IDPrefix    string        `yaml:"id_prefix"`
	Mode        string        `yaml:"mode,omitempty"`
	// Wait bounds how long a request waits for a newly created pod's entry to
	// propagate to the local SPIRE agent (SPIRE answers PermissionDenied until
	// it does). Zero means no wait; at most 15s.
	Wait       time.Duration `yaml:"wait,omitempty"`
	Kubernetes kubeConfig    `yaml:"kubernetes"`
	Routes     []routeConfig `yaml:"routes"`
}

// routeConfig binds a set of destinations to one JWT audience, so a token
// minted for one upstream is not accepted by another.
type routeConfig struct {
	Audience string                 `yaml:"audience"`
	Rules    []hostmatch.RuleConfig `yaml:"rules"`
}

type route struct {
	audience string
	rules    []hostmatch.Rule
}

// Pod is the minimal view of the pod that owns a source IP.
type Pod struct {
	Namespace string
	Name      string
	UID       string
}

// PodResolver maps a source IP to the single running pod that owns it.
// It returns ErrNoPod when no eligible pod owns the IP and ErrAmbiguousPod
// when more than one does.
type PodResolver interface {
	Resolve(ctx context.Context, ip string) (Pod, error)
}

var (
	ErrNoPod        = errors.New("no eligible pod owns the source IP")
	ErrAmbiguousPod = errors.New("more than one eligible pod owns the source IP")
)

// SVID is a fetched JWT-SVID. Token is secret and must never be logged.
type SVID struct {
	Token     string
	SPIFFEID  string
	IssuedAt  time.Time
	ExpiresAt time.Time
}

// SVIDFetcher fetches JWT-SVIDs for a workload described by selectors.
type SVIDFetcher interface {
	FetchJWTSVIDs(ctx context.Context, audience string, selectors []*types.Selector) ([]SVID, error)
}

// Transform is the spiffe_jwt_svid transform.
type Transform struct {
	routes       []route
	header       string
	trustDomain  string
	idPrefix     string
	observe      bool
	wait         time.Duration
	pollInterval time.Duration
	pods         PodResolver
	fetcher      SVIDFetcher
	now          func() time.Time
	logger       *slog.Logger

	sf    singleflight.Group
	mu    sync.Mutex
	cache map[cacheKey]SVID
}

func factory(cfg yaml.Node, logger *slog.Logger) (transform.Transformer, error) {
	var c config
	if err := cfg.Decode(&c); err != nil {
		return nil, fmt.Errorf("parsing %s config: %w", name, err)
	}
	if !strings.HasPrefix(c.AdminSocket, "/") {
		return nil, fmt.Errorf("%s: \"admin_socket\" must be an absolute Unix socket path", name)
	}
	// Validate all config fields before constructing network clients so an
	// invalid config never leaks a gRPC ClientConn or HTTP transport.
	tr, err := newFromConfig(c, logger, nil, nil)
	if err != nil {
		return nil, err
	}
	pods, err := newKubePodResolver(c.Kubernetes)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", name, err)
	}
	fetcher, err := newDelegatedFetcher(c.AdminSocket)
	if err != nil {
		_ = pods.Close()
		return nil, fmt.Errorf("%s: %w", name, err)
	}
	tr.pods = pods
	tr.fetcher = fetcher
	return tr, nil
}

func newFromConfig(c config, logger *slog.Logger, pods PodResolver, fetcher SVIDFetcher) (*Transform, error) {
	if c.TrustDomain == "" || strings.ContainsAny(c.TrustDomain, "/:") {
		return nil, fmt.Errorf("%s: \"trust_domain\" is required and must be a bare trust domain name", name)
	}
	if !strings.HasPrefix(c.IDPrefix, "/") || !strings.HasSuffix(c.IDPrefix, "/") || len(c.IDPrefix) < 3 {
		return nil, fmt.Errorf("%s: \"id_prefix\" must be a path like \"/sandbox/\"", name)
	}
	if len(c.Routes) == 0 {
		return nil, fmt.Errorf("%s: at least one entry in \"routes\" is required", name)
	}
	routes := make([]route, 0, len(c.Routes))
	for i, rc := range c.Routes {
		if rc.Audience == "" {
			return nil, fmt.Errorf("%s: routes[%d] needs an \"audience\"", name, i)
		}
		rules, err := hostmatch.CompileRules(rc.Rules, name)
		if err != nil {
			return nil, err
		}
		if len(rules) == 0 {
			return nil, fmt.Errorf("%s: routes[%d] needs at least one entry in \"rules\"", name, i)
		}
		routes = append(routes, route{audience: rc.Audience, rules: rules})
	}
	header := strings.TrimSpace(c.Header)
	if header == "" {
		header = defaultHeader
	}
	if !httpguts.ValidHeaderFieldName(header) {
		return nil, fmt.Errorf("%s: \"header\" %q is not a valid HTTP header name", name, header)
	}
	header = http.CanonicalHeaderKey(header)
	switch strings.ToLower(header) {
	case "authorization", "host", "proxy-authorization", "cookie", "content-length", "transfer-encoding":
		return nil, fmt.Errorf("%s: \"header\" %q is not allowed", name, header)
	}
	var observe bool
	switch c.Mode {
	case "", "enforce":
	case "observe":
		observe = true
	default:
		return nil, fmt.Errorf("%s: \"mode\" must be \"enforce\" or \"observe\"", name)
	}
	if c.Wait < 0 || c.Wait > 15*time.Second {
		return nil, fmt.Errorf("%s: \"wait\" must be between 0 and 15s", name)
	}
	return &Transform{
		routes:       routes,
		header:       header,
		trustDomain:  c.TrustDomain,
		idPrefix:     c.IDPrefix,
		observe:      observe,
		wait:         c.Wait,
		pollInterval: defaultPollInterval,
		pods:         pods,
		fetcher:      fetcher,
		now:          time.Now,
		logger:       logger,
		cache:        make(map[cacheKey]SVID),
	}, nil
}

func (t *Transform) Name() string { return name }

// Close releases the SPIRE gRPC connection and idle Kubernetes API connections
// when the transform pipeline is replaced or shut down.
func (t *Transform) Close() error {
	var errs []error
	if c, ok := t.fetcher.(io.Closer); ok {
		if err := c.Close(); err != nil {
			errs = append(errs, err)
		}
	}
	if c, ok := t.pods.(io.Closer); ok {
		if err := c.Close(); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// unidentified handles a matching request that cannot carry an identity.
// In enforce mode it is refused. In observe mode it continues without the
// header (any client copy was already stripped), for staged rollouts where
// some sources do not have SPIRE registration entries yet.
func (t *Transform) unidentified(tctx *transform.TransformContext, reason string) (*transform.TransformResult, error) {
	if t.observe {
		tctx.Annotate("unidentified", reason)
		return &transform.TransformResult{Action: transform.ActionContinue}, nil
	}
	tctx.Annotate("rejected", reason)
	return &transform.TransformResult{Action: transform.ActionReject}, nil
}

func (t *Transform) TransformRequest(ctx context.Context, tctx *transform.TransformContext, req *http.Request) (*transform.TransformResult, error) {
	// Never let a workload supply its own identity, on any request. Delete all
	// case variants in case an earlier transform inserted a non-canonical key.
	if stripHeaderCaseInsensitive(req.Header, t.header) {
		tctx.Annotate("stripped", []string{"header:" + t.header})
	}

	// A CONNECT only opens a tunnel; each request inside it passes through
	// this transform again and carries the identity there.
	if req.Method == http.MethodConnect {
		return &transform.TransformResult{Action: transform.ActionContinue}, nil
	}
	audience, ok := t.audienceFor(req)
	if !ok {
		return &transform.TransformResult{Action: transform.ActionContinue}, nil
	}
	if tctx.Mode != transform.ModeMITM {
		return t.unidentified(tctx, "mitm_required")
	}

	ip, err := sourceIP(req.RemoteAddr)
	if err != nil {
		return t.unidentified(tctx, "bad_remote_addr")
	}
	pod, err := t.pods.Resolve(ctx, ip)
	switch {
	case errors.Is(err, ErrNoPod):
		return t.unidentified(tctx, "no_pod")
	case errors.Is(err, ErrAmbiguousPod):
		return t.unidentified(tctx, "ambiguous_pod")
	case err != nil:
		t.logger.Warn("spiffe_jwt_svid: pod lookup failed", slog.String("error", err.Error()))
		return t.unidentified(tctx, "pod_lookup_failed")
	}

	svid, err := t.svidWithWait(ctx, pod.UID, audience)
	if err != nil {
		t.logger.Warn("spiffe_jwt_svid: no svid", slog.String("pod_uid", pod.UID), slog.String("error", err.Error()))
		return t.unidentified(tctx, "svid_unavailable")
	}

	req.Header.Set(t.header, "Bearer "+svid.Token)
	tctx.Annotate("spiffe_id", svid.SPIFFEID)
	tctx.Annotate("pod", pod.Namespace+"/"+pod.Name)
	tctx.Annotate("pod_uid", pod.UID)
	tctx.Annotate("audience", audience)
	tctx.Annotate("injected", []string{"header:" + t.header})
	return &transform.TransformResult{Action: transform.ActionContinue}, nil
}

func (t *Transform) TransformResponse(_ context.Context, _ *transform.TransformContext, _ *http.Request, resp *http.Response) (*transform.TransformResult, error) {
	// Never let an echoing upstream reflect the injected SVID back to the workload.
	if resp != nil {
		stripHeaderCaseInsensitive(resp.Header, t.header)
	}
	return &transform.TransformResult{Action: transform.ActionContinue}, nil
}

// svidWithWait fetches an SVID and, when wait is configured, keeps polling
// while SPIRE answers PermissionDenied (a newly created pod's registration
// entry still propagating to the local agent). One overall deadline bounds the
// first fetch, every retry RPC, and every sleep; client cancellation ends it
// immediately; non-PermissionDenied errors return at once.
func (t *Transform) svidWithWait(ctx context.Context, podUID, audience string) (SVID, error) {
	if t.wait <= 0 {
		return t.svidFor(ctx, podUID, audience)
	}
	fctx, cancel := context.WithTimeout(ctx, t.wait)
	defer cancel()
	svid, err := t.svidFor(fctx, podUID, audience)
	interval := t.pollInterval
	if interval <= 0 {
		interval = defaultPollInterval
	}
	for err != nil && status.Code(err) == codes.PermissionDenied && fctx.Err() == nil {
		timer := time.NewTimer(interval)
		select {
		case <-fctx.Done():
			timer.Stop()
		case <-timer.C:
			svid, err = t.svidFor(fctx, podUID, audience)
		}
	}
	return svid, err
}

// audienceFor returns the audience of the first route matching req.
func (t *Transform) audienceFor(req *http.Request) (string, bool) {
	for _, r := range t.routes {
		if hostmatch.MatchAnyRule(r.rules, req) {
			return r.audience, true
		}
	}
	return "", false
}

type cacheKey struct{ podUID, audience string }

// svidFor returns a cached SVID until half its lifetime has passed, then
// fetches a fresh one (coalesced per podUID+audience via singleflight). A
// fetch failure evicts the cache entry, so deleting the registration entry
// stops injection at the next refresh at the latest.
func (t *Transform) svidFor(ctx context.Context, podUID, audience string) (SVID, error) {
	now := t.now()
	key := cacheKey{podUID, audience}
	t.mu.Lock()
	cached, ok := t.cache[key]
	t.mu.Unlock()
	if ok && now.Before(cached.IssuedAt.Add(cached.ExpiresAt.Sub(cached.IssuedAt)/2)) {
		return cached, nil
	}

	type result struct {
		svid SVID
		err  error
	}
	sfKey := podUID + "\x00" + audience
	fetchTimeout := defaultFetchTimeout
	if deadline, ok := ctx.Deadline(); ok {
		if rem := time.Until(deadline); rem > 0 && rem < fetchTimeout {
			fetchTimeout = rem
		}
	}
	ch := t.sf.DoChan(sfKey, func() (any, error) {
		fctx, cancel := context.WithTimeout(context.Background(), fetchTimeout)
		defer cancel()
		svids, err := t.fetcher.FetchJWTSVIDs(fctx, audience, []*types.Selector{{Type: "k8s", Value: "pod-uid:" + podUID}})
		if err == nil {
			ts := t.now()
			var svid SVID
			svid, err = t.pickSVID(svids, ts)
			if err == nil {
				t.mu.Lock()
				for k, v := range t.cache {
					if !v.ExpiresAt.After(ts) {
						delete(t.cache, k)
					}
				}
				if len(t.cache) >= maxSVIDCacheEntries {
					clear(t.cache)
				}
				t.cache[key] = svid
				t.mu.Unlock()
				return result{svid: svid}, nil
			}
		}
		t.mu.Lock()
		delete(t.cache, key)
		t.mu.Unlock()
		return result{err: err}, nil
	})
	select {
	case <-ctx.Done():
		return SVID{}, ctx.Err()
	case res := <-ch:
		r := res.Val.(result)
		return r.svid, r.err
	}
}

func stripHeaderCaseInsensitive(h http.Header, target string) bool {
	found := false
	for k := range h {
		if strings.EqualFold(k, target) {
			delete(h, k)
			found = true
		}
	}
	return found
}

func (t *Transform) pickSVID(svids []SVID, now time.Time) (SVID, error) {
	if len(svids) != 1 {
		return SVID{}, fmt.Errorf("expected exactly one JWT-SVID, got %d", len(svids))
	}
	s := svids[0]
	want := "spiffe://" + t.trustDomain + t.idPrefix
	if !strings.HasPrefix(s.SPIFFEID, want) || len(s.SPIFFEID) == len(want) {
		return SVID{}, fmt.Errorf("SPIFFE ID %q is outside %q", s.SPIFFEID, want)
	}
	if s.Token == "" || !s.ExpiresAt.After(now) || !s.ExpiresAt.After(s.IssuedAt) {
		return SVID{}, errors.New("JWT-SVID is empty or expired")
	}
	return s, nil
}

func sourceIP(remoteAddr string) (string, error) {
	host, _, err := net.SplitHostPort(remoteAddr)
	if err != nil {
		return "", err
	}
	ip := net.ParseIP(host)
	if ip == nil {
		return "", fmt.Errorf("remote address %q is not an IP", remoteAddr)
	}
	return ip.String(), nil
}

// delegatedFetcher calls the SPIRE agent Delegated Identity API.
type delegatedFetcher struct {
	conn   *grpc.ClientConn
	client delegatedidentityv1.DelegatedIdentityClient
}

func newDelegatedFetcher(socket string) (*delegatedFetcher, error) {
	if !strings.HasPrefix(socket, "/") {
		return nil, fmt.Errorf("\"admin_socket\" must be an absolute Unix socket path")
	}
	conn, err := grpc.NewClient("unix://"+socket, grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		return nil, fmt.Errorf("dialing SPIRE agent admin socket: %w", err)
	}
	return &delegatedFetcher{
		conn:   conn,
		client: delegatedidentityv1.NewDelegatedIdentityClient(conn),
	}, nil
}

func (d *delegatedFetcher) Close() error {
	if d.conn != nil {
		return d.conn.Close()
	}
	return nil
}

func (d *delegatedFetcher) FetchJWTSVIDs(ctx context.Context, audience string, selectors []*types.Selector) ([]SVID, error) {
	resp, err := d.client.FetchJWTSVIDs(ctx, &delegatedidentityv1.FetchJWTSVIDsRequest{
		Audience:  []string{audience},
		Selectors: selectors,
	})
	if err != nil {
		return nil, err
	}
	out := make([]SVID, 0, len(resp.GetSvids()))
	for _, s := range resp.GetSvids() {
		id := s.GetId()
		out = append(out, SVID{
			Token:     s.GetToken(),
			SPIFFEID:  "spiffe://" + id.GetTrustDomain() + id.GetPath(),
			IssuedAt:  time.Unix(s.GetIssuedAt(), 0),
			ExpiresAt: time.Unix(s.GetExpiresAt(), 0),
		})
	}
	return out, nil
}
