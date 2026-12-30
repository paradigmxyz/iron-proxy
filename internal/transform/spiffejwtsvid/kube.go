package spiffejwtsvid

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"

	"golang.org/x/sync/singleflight"
)

const (
	defaultAPIServer   = "https://kubernetes.default.svc"
	defaultTokenPath   = "/var/run/secrets/kubernetes.io/serviceaccount/token"
	defaultCAPath      = "/var/run/secrets/kubernetes.io/serviceaccount/ca.crt"
	maxPodCacheTTL     = 5 * time.Second
	maxPodCacheEntries = 4096
)

type kubeConfig struct {
	APIServer     string        `yaml:"api_server,omitempty"`
	TokenPath     string        `yaml:"token_path,omitempty"`
	CAPath        string        `yaml:"ca_path,omitempty"`
	Namespaces    []string      `yaml:"namespaces"`
	LabelSelector string        `yaml:"label_selector"`
	CacheTTL      time.Duration `yaml:"cache_ttl,omitempty"`
}

// kubePodResolver looks a source IP up with a field-selected pod list:
// one Running, non-terminating, non-hostNetwork pod across the namespaces,
// matching the label selector, whose status.podIP is the IP. Results
// (including misses) are cached for CacheTTL, which bounds how long a
// deleted pod can still resolve.
type kubePodResolver struct {
	cfg    kubeConfig
	client *http.Client
	now    func() time.Time

	sf    singleflight.Group
	mu    sync.Mutex
	cache map[string]cachedPod
}

type cachedPod struct {
	pod Pod
	err error
	at  time.Time
}

func validateKubeConfig(c *kubeConfig) error {
	if len(c.Namespaces) == 0 {
		return fmt.Errorf("\"kubernetes.namespaces\" needs at least one namespace")
	}
	for _, ns := range c.Namespaces {
		if strings.TrimSpace(ns) == "" {
			return fmt.Errorf("\"kubernetes.namespaces\" contains an empty name")
		}
	}
	if strings.TrimSpace(c.LabelSelector) == "" {
		return fmt.Errorf("\"kubernetes.label_selector\" is required (scope lookups to workload pods)")
	}
	if c.APIServer == "" {
		c.APIServer = defaultAPIServer
	}
	u, err := url.Parse(c.APIServer)
	if err != nil || !strings.EqualFold(u.Scheme, "https") || u.Host == "" || u.RawQuery != "" || u.Fragment != "" {
		return fmt.Errorf("\"kubernetes.api_server\" must be an https origin without query or fragment")
	}
	if c.TokenPath == "" {
		c.TokenPath = defaultTokenPath
	}
	if c.CAPath == "" {
		c.CAPath = defaultCAPath
	}
	if c.CacheTTL < 0 {
		return fmt.Errorf("\"kubernetes.cache_ttl\" must not be negative")
	}
	if c.CacheTTL == 0 {
		c.CacheTTL = defaultPodCacheTTL
	}
	if c.CacheTTL > maxPodCacheTTL {
		return fmt.Errorf("\"kubernetes.cache_ttl\" must be at most %s", maxPodCacheTTL)
	}
	return nil
}

func newKubePodResolver(c kubeConfig) (*kubePodResolver, error) {
	if err := validateKubeConfig(&c); err != nil {
		return nil, err
	}
	caPEM, err := os.ReadFile(c.CAPath)
	if err != nil {
		return nil, fmt.Errorf("reading Kubernetes CA: %w", err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(caPEM) {
		return nil, fmt.Errorf("no certificates in Kubernetes CA %q", c.CAPath)
	}
	return newKubePodResolverWithClient(c, &http.Client{
		Timeout: 5 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
		Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}},
	}), nil
}

func (k *kubePodResolver) Close() error {
	if k.client != nil {
		k.client.CloseIdleConnections()
	}
	return nil
}

func newKubePodResolverWithClient(c kubeConfig, client *http.Client) *kubePodResolver {
	if c.CacheTTL <= 0 {
		c.CacheTTL = defaultPodCacheTTL
	}
	return &kubePodResolver{cfg: c, client: client, now: time.Now, cache: make(map[string]cachedPod)}
}

type podList struct {
	Items []struct {
		Metadata struct {
			Name              string  `json:"name"`
			Namespace         string  `json:"namespace"`
			UID               string  `json:"uid"`
			DeletionTimestamp *string `json:"deletionTimestamp"`
		} `json:"metadata"`
		Spec struct {
			HostNetwork bool `json:"hostNetwork"`
		} `json:"spec"`
		Status struct {
			Phase  string `json:"phase"`
			PodIP  string `json:"podIP"`
			PodIPs []struct {
				IP string `json:"ip"`
			} `json:"podIPs"`
		} `json:"status"`
	} `json:"items"`
}

func (k *kubePodResolver) Resolve(ctx context.Context, ip string) (Pod, error) {
	now := k.now()
	k.mu.Lock()
	if c, ok := k.cache[ip]; ok && now.Sub(c.at) < k.cfg.CacheTTL {
		k.mu.Unlock()
		return c.pod, c.err
	}
	k.mu.Unlock()

	type result struct {
		pod Pod
		err error
	}
	ch := k.sf.DoChan(ip, func() (any, error) {
		lookupCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		pod, err := k.lookup(lookupCtx, ip)
		if err == nil || err == ErrNoPod || err == ErrAmbiguousPod {
			ts := k.now()
			k.mu.Lock()
			for key, c := range k.cache {
				if ts.Sub(c.at) >= k.cfg.CacheTTL {
					delete(k.cache, key)
				}
			}
			if len(k.cache) >= maxPodCacheEntries {
				clear(k.cache)
			}
			k.cache[ip] = cachedPod{pod: pod, err: err, at: ts}
			k.mu.Unlock()
		}
		return result{pod: pod, err: err}, nil
	})
	select {
	case <-ctx.Done():
		return Pod{}, ctx.Err()
	case res := <-ch:
		r := res.Val.(result)
		return r.pod, r.err
	}
}

func (k *kubePodResolver) lookup(ctx context.Context, ip string) (Pod, error) {
	tokenBytes, err := os.ReadFile(k.cfg.TokenPath)
	if err != nil {
		return Pod{}, fmt.Errorf("reading service account token: %w", err)
	}
	token := strings.TrimSpace(string(tokenBytes))

	// A source IP must map to exactly one eligible pod across every
	// configured namespace, so each namespace is listed and the matches pooled.
	var found []Pod
	for _, ns := range k.cfg.Namespaces {
		pods, err := k.list(ctx, ns, ip, token)
		if err != nil {
			return Pod{}, err
		}
		found = append(found, pods...)
	}
	switch len(found) {
	case 0:
		return Pod{}, ErrNoPod
	case 1:
		return found[0], nil
	default:
		return Pod{}, ErrAmbiguousPod
	}
}

func (k *kubePodResolver) list(ctx context.Context, namespace, ip, token string) ([]Pod, error) {
	q := url.Values{}
	q.Set("labelSelector", k.cfg.LabelSelector)
	q.Set("fieldSelector", "status.podIP="+ip+",status.phase=Running")
	q.Set("resourceVersion", "0")
	u := strings.TrimRight(k.cfg.APIServer, "/") + "/api/v1/namespaces/" + url.PathEscape(namespace) + "/pods?" + q.Encode()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Accept", "application/json")
	resp, err := k.client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("listing pods: %w", err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return nil, fmt.Errorf("reading pod list: %w", err)
	}
	if resp.StatusCode != http.StatusOK {
		var statusErr struct {
			Message string `json:"message"`
		}
		if json.Unmarshal(body, &statusErr) == nil && statusErr.Message != "" {
			msg := statusErr.Message
			if len(msg) > 200 {
				msg = msg[:200] + "..."
			}
			return nil, fmt.Errorf("listing pods: HTTP %d: %s", resp.StatusCode, msg)
		}
		return nil, fmt.Errorf("listing pods: HTTP %d", resp.StatusCode)
	}
	var list podList
	if err := json.Unmarshal(body, &list); err != nil {
		return nil, fmt.Errorf("decoding pod list: %w", err)
	}

	var found []Pod
	for _, it := range list.Items {
		// Re-check every condition locally; never trust the field selector alone.
		if it.Spec.HostNetwork || it.Metadata.DeletionTimestamp != nil || it.Status.Phase != "Running" || it.Metadata.UID == "" {
			continue
		}
		if !hasIP(it.Status.PodIP, it.Status.PodIPs, ip) {
			continue
		}
		found = append(found, Pod{Namespace: it.Metadata.Namespace, Name: it.Metadata.Name, UID: it.Metadata.UID})
	}
	return found, nil
}

func hasIP(primary string, all []struct {
	IP string `json:"ip"`
}, ip string) bool {
	if primary == ip {
		return true
	}
	for _, p := range all {
		if p.IP == ip {
			return true
		}
	}
	return false
}
