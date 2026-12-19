package mcp

import (
	"encoding/json"
	"fmt"
	"math"
	"regexp"
	"strconv"
	"strings"
)

// clause is a compiled argument constraint. Exactly one of equals, in, or
// matches is set.
type clause struct {
	path    []string
	equals  any
	hasEq   bool
	in      []any
	matches *regexp.Regexp
}

func compileClauses(configs []ClauseConfig, prefix string) ([]clause, error) {
	if len(configs) == 0 {
		return nil, nil
	}
	out := make([]clause, 0, len(configs))
	for i, cc := range configs {
		if cc.Path == "" {
			return nil, fmt.Errorf("%s.when[%d]: path is required", prefix, i)
		}
		set := 0
		if cc.Equals != nil {
			set++
		}
		if cc.In != nil {
			set++
		}
		if cc.Matches != "" {
			set++
		}
		if set != 1 {
			return nil, fmt.Errorf("%s.when[%d]: exactly one of equals, in, matches is required", prefix, i)
		}
		c := clause{path: splitPath(cc.Path)}
		switch {
		case cc.Equals != nil:
			c.equals = normalizeJSONScalar(cc.Equals)
			c.hasEq = true
		case cc.In != nil:
			c.in = make([]any, len(cc.In))
			for j, v := range cc.In {
				c.in[j] = normalizeJSONScalar(v)
			}
		case cc.Matches != "":
			re, err := regexp.Compile(cc.Matches)
			if err != nil {
				return nil, fmt.Errorf("%s.when[%d]: invalid matches regex: %w", prefix, i, err)
			}
			c.matches = re
		}
		out = append(out, c)
	}
	return out, nil
}

func splitPath(p string) []string {
	if p == "" {
		return nil
	}
	return strings.Split(p, ".")
}

// evaluate returns true if the clause holds for the supplied params (typically
// the JSON-RPC params object).
func (c clause) evaluate(params any) bool {
	v, ok := resolvePath(params, c.path)
	if !ok {
		return false
	}
	switch {
	case c.hasEq:
		return jsonScalarEquals(v, c.equals)
	case c.in != nil:
		for _, want := range c.in {
			if jsonScalarEquals(v, want) {
				return true
			}
		}
		return false
	case c.matches != nil:
		s, ok := v.(string)
		if !ok {
			return false
		}
		return c.matches.MatchString(s)
	}
	return false
}

// resolvePath walks a dotted path through a JSON-decoded value. Numeric
// segments index into arrays; all other segments index into maps. Returns
// (value, true) on success, (nil, false) on missing or type mismatch.
func resolvePath(root any, segments []string) (any, bool) {
	cur := root
	for _, seg := range segments {
		switch v := cur.(type) {
		case map[string]any:
			next, ok := v[seg]
			if !ok {
				return nil, false
			}
			cur = next
		case []any:
			idx, err := strconv.Atoi(seg)
			if err != nil || idx < 0 || idx >= len(v) {
				return nil, false
			}
			cur = v[idx]
		default:
			return nil, false
		}
	}
	return cur, true
}

// maxExactFloat64Int is 2^53, the largest integer magnitude up to which every
// integer has an exact float64 representation.
const maxExactFloat64Int = 1 << 53

// normalizeJSONScalar normalizes Go and JSON numeric scalars into int64,
// uint64, or float64 without routing large integers through float64.
func normalizeJSONScalar(v any) any {
	switch x := v.(type) {
	case int:
		return int64(x)
	case int32:
		return int64(x)
	case int64:
		return x
	case uint:
		return uint64(x)
	case uint32:
		return uint64(x)
	case uint64:
		return x
	case float32:
		return float64(x)
	case float64:
		return x
	case json.Number:
		s := string(x)
		if i, err := strconv.ParseInt(s, 10, 64); err == nil {
			return i
		}
		if u, err := strconv.ParseUint(s, 10, 64); err == nil {
			return u
		}
		if f, err := strconv.ParseFloat(s, 64); err == nil {
			return f
		}
		return x
	}
	return v
}

func jsonScalarEquals(a, b any) bool {
	a = normalizeJSONScalar(a)
	b = normalizeJSONScalar(b)
	switch av := a.(type) {
	case int64:
		switch bv := b.(type) {
		case int64:
			return av == bv
		case uint64:
			return av >= 0 && uint64(av) == bv
		case float64:
			return int64EqualsFloat64(av, bv)
		}
		return false
	case uint64:
		switch bv := b.(type) {
		case uint64:
			return av == bv
		case int64:
			return bv >= 0 && av == uint64(bv)
		case float64:
			return uint64EqualsFloat64(av, bv)
		}
		return false
	case float64:
		switch bv := b.(type) {
		case float64:
			return av == bv
		case int64:
			return int64EqualsFloat64(bv, av)
		case uint64:
			return uint64EqualsFloat64(bv, av)
		}
		return false
	}
	return a == b
}

func int64EqualsFloat64(i int64, f float64) bool {
	if i < -maxExactFloat64Int || i > maxExactFloat64Int {
		return false
	}
	if math.IsNaN(f) || math.IsInf(f, 0) || math.Trunc(f) != f {
		return false
	}
	return f >= -maxExactFloat64Int && f <= maxExactFloat64Int && int64(f) == i
}

func uint64EqualsFloat64(u uint64, f float64) bool {
	if u > maxExactFloat64Int {
		return false
	}
	if math.IsNaN(f) || math.IsInf(f, 0) || math.Trunc(f) != f {
		return false
	}
	return f >= 0 && f <= maxExactFloat64Int && uint64(f) == u
}
