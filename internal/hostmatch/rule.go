package hostmatch

import (
	"fmt"
	"net"
	"net/http"
	"strconv"
	"strings"
)

// RuleConfig is the YAML-decoded form of a host/method/path/port matching rule.
type RuleConfig struct {
	Host    string   `yaml:"host,omitempty"`
	CIDR    string   `yaml:"cidr,omitempty"`
	Methods []string `yaml:"methods,omitempty"`
	Paths   []string `yaml:"paths,omitempty"`
	Ports   []int    `yaml:"ports,omitempty"`
	// RequireTLS limits the rule to requests that arrived inside TLS (a
	// MITM'd or direct HTTPS request). A plain-HTTP request never matches.
	// Set it on rules that inject a credential, so the credential is never
	// sent upstream in clear text. Only callers that compile with
	// CompileRulesAllowRequireTLS accept it; CompileRules rejects it, because
	// on a policy rule it would let plain-HTTP requests skip the policy.
	RequireTLS bool `yaml:"require_tls,omitempty"`
}

// Rule is a compiled matching rule ready for use.
type Rule struct {
	Matcher    *Matcher
	Methods    map[string]bool // nil = all methods
	Paths      []string        // nil = all paths
	Ports      map[int]bool    // nil = all ports
	RequireTLS bool            // true = plain-HTTP requests never match
}

// MatchesHostAndPort returns true if req matches this rule's host/CIDR and
// port conditions, ignoring method, path, and require_tls. Used for tunnel
// preflight checks where the synthetic CONNECT carries the destination host
// and port but not the inner request's method or path.
func (r *Rule) MatchesHostAndPort(req *http.Request) bool {
	if !r.matchesPort(req) {
		return false
	}
	return r.Matcher.Matches(StripPort(req.Host))
}

// MatchesRequest returns true if req matches this rule, including the
// require_tls and port conditions.
func (r *Rule) MatchesRequest(req *http.Request) bool {
	if r.RequireTLS && req.TLS == nil {
		return false
	}
	if !r.matchesPort(req) {
		return false
	}
	return r.matches(StripPort(req.Host), req.Method, req.URL.Path)
}

func (r *Rule) matchesPort(req *http.Request) bool {
	if r.Ports == nil {
		return true
	}
	port, ok := requestPort(req)
	return ok && r.Ports[port]
}

// requestPort extracts the effective destination port from req.Host, falling
// back to 443 for TLS requests and 80 for plain HTTP when no port is present.
func requestPort(req *http.Request) (int, bool) {
	if _, portStr, err := net.SplitHostPort(req.Host); err == nil {
		p, convErr := strconv.ParseUint(portStr, 10, 16)
		if convErr != nil || p < 1 {
			return 0, false
		}
		return int(p), true
	}
	if req.TLS != nil {
		return 443, true
	}
	return 80, true
}

// matches returns true if host, method and path match this rule. It does not
// apply require_tls.
func (r *Rule) matches(host, method, path string) bool {
	if !r.Matcher.Matches(host) {
		return false
	}
	if r.Methods != nil && !r.Methods[method] {
		return false
	}
	if r.Paths != nil && !MatchAnyPath(r.Paths, path) {
		return false
	}
	return true
}

// CompileRules compiles a list of RuleConfigs into Rules. It rejects
// require_tls: on a rule that enforces a policy (judge, header_allowlist,
// grpc, MCP policy, ...), a plain-HTTP request would stop matching and skip
// the policy. Callers where not matching is safe use
// CompileRulesAllowRequireTLS instead.
// The prefix is used for error messages (e.g. "allowlist" or "grpc transform \"foo\"").
func CompileRules(configs []RuleConfig, prefix string) ([]Rule, error) {
	for i, rc := range configs {
		if rc.RequireTLS {
			return nil, fmt.Errorf("%s: rules[%d]: require_tls is not supported here: it would let plain-HTTP requests skip this rule", prefix, i)
		}
	}
	return compileRules(configs, prefix)
}

// CompileRulesAllowRequireTLS is CompileRules for the credential injectors,
// where a rule not matching is safe: no match means no credential is added.
func CompileRulesAllowRequireTLS(configs []RuleConfig, prefix string) ([]Rule, error) {
	return compileRules(configs, prefix)
}

func compileRules(configs []RuleConfig, prefix string) ([]Rule, error) {
	var rules []Rule
	for i, rc := range configs {
		if rc.Host != "" && rc.CIDR != "" {
			return nil, fmt.Errorf("%s: rules[%d]: host and cidr are mutually exclusive", prefix, i)
		}
		if rc.Host == "" && rc.CIDR == "" {
			return nil, fmt.Errorf("%s: rules[%d]: one of host or cidr is required", prefix, i)
		}

		var domains, cidrs []string
		if rc.Host != "" {
			domains = []string{rc.Host}
		}
		if rc.CIDR != "" {
			cidrs = []string{rc.CIDR}
		}

		m, err := New(domains, cidrs)
		if err != nil {
			return nil, fmt.Errorf("%s: rules[%d]: %w", prefix, i, err)
		}

		for _, p := range rc.Paths {
			if !strings.HasPrefix(p, "/") {
				return nil, fmt.Errorf("%s: rules[%d]: path %q must start with /", prefix, i, p)
			}
		}

		r := Rule{Matcher: m, RequireTLS: rc.RequireTLS}
		if !isWildcard(rc.Methods) {
			r.Methods = make(map[string]bool, len(rc.Methods))
			for _, method := range rc.Methods {
				r.Methods[strings.ToUpper(method)] = true
			}
		}
		if len(rc.Paths) > 0 {
			r.Paths = rc.Paths
		}
		if len(rc.Ports) > 0 {
			r.Ports = make(map[int]bool, len(rc.Ports))
			for _, port := range rc.Ports {
				if port < 1 || port > 65535 {
					return nil, fmt.Errorf("%s: rules[%d]: port %d must be between 1 and 65535", prefix, i, port)
				}
				r.Ports[port] = true
			}
		}

		rules = append(rules, r)
	}
	return rules, nil
}

func isWildcard(methods []string) bool {
	return len(methods) == 0 || (len(methods) == 1 && methods[0] == "*")
}

// MatchAnyRule returns true if the request matches any rule in the list.
func MatchAnyRule(rules []Rule, req *http.Request) bool {
	host := StripPort(req.Host)
	for i := range rules {
		r := &rules[i]
		if r.RequireTLS && req.TLS == nil {
			continue
		}
		if !r.matchesPort(req) {
			continue
		}
		if r.matches(host, req.Method, req.URL.Path) {
			return true
		}
	}
	return false
}

// MatchAnyRuleHostAndPort returns true if the request matches any rule's
// host/CIDR and port conditions, ignoring method, path, and require_tls.
func MatchAnyRuleHostAndPort(rules []Rule, req *http.Request) bool {
	host := StripPort(req.Host)
	for i := range rules {
		r := &rules[i]
		if !r.matchesPort(req) {
			continue
		}
		if r.Matcher.Matches(host) {
			return true
		}
	}
	return false
}
