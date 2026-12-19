package hostmatch

import (
	"path"
	"strings"
)

// normalizePath strips path parameters (";params") from each segment,
// collapses consecutive slashes, resolves dot segments, and strips any
// trailing slash (except for root "/").
func normalizePath(p string) string {
	if p == "" {
		return ""
	}
	if strings.ContainsRune(p, ';') {
		segs := strings.Split(p, "/")
		for i, seg := range segs {
			if idx := strings.IndexByte(seg, ';'); idx >= 0 {
				segs[i] = seg[:idx]
			}
		}
		p = strings.Join(segs, "/")
	}
	return path.Clean(p)
}

// MatchPath checks if reqPath matches a path pattern. Both pattern and reqPath
// are normalized before matching. Patterns ending in /* match any path under
// that prefix (e.g. /v1/* matches /v1/models and /v1). Other patterns use
// path.Match glob semantics.
func MatchPath(pattern, reqPath string) bool {
	pattern = normalizePath(pattern)
	reqPath = normalizePath(reqPath)
	if strings.HasSuffix(pattern, "/*") {
		prefix := pattern[:len(pattern)-1] // "/v1/"
		base := pattern[:len(pattern)-2]   // "/v1"
		return strings.HasPrefix(reqPath, prefix) || reqPath == base
	}
	matched, _ := path.Match(pattern, reqPath)
	return matched
}

// MatchAnyPath returns true if reqPath matches any of the given patterns.
func MatchAnyPath(patterns []string, reqPath string) bool {
	for _, p := range patterns {
		if MatchPath(p, reqPath) {
			return true
		}
	}
	return false
}
