package hostmatch

import (
	"fmt"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestMatchGlob(t *testing.T) {
	tests := []struct {
		pattern string
		name    string
		want    bool
	}{
		{"*.example.com", "foo.example.com", true},
		{"*.example.com", "FOO.EXAMPLE.COM", true},
		{"*.EXAMPLE.COM", "foo.example.com", true},
		{"*.example.com", "bar.baz.example.com", true},
		{"*.example.com", "example.com", true},
		{"*.example.com", "EXAMPLE.COM", true},
		{"*.example.com", "notexample.com", false},
		{"exact.example.com", "exact.example.com", true},
		{"exact.example.com", "EXACT.EXAMPLE.COM", true},
		{"exact.example.com", "other.example.com", false},
		// A mid-string "*" matches any run of characters, including none and dots.
		{"prefix-*.example.com", "prefix-else.example.com", true},
		{"prefix-*.example.com", "prefix-.example.com", true},
		{"prefix-*.example.com", "prefix-a.b.example.com", true},
		{"prefix-*.example.com", "other-else.example.com", false},
		// "?" matches exactly one character, which may be a dot.
		{"prefix-?.example.com", "prefix-a.example.com", true},
		{"prefix-?.example.com", "prefix-1.example.com", true},
		{"prefix-?.example.com", "prefix-..example.com", true},
		{"prefix-?.example.com", "prefix-.example.com", false},
		{"prefix-?.example.com", "prefix-12.example.com", false},
		// A class matches one character from the range.
		{"prefix-[0-9].example.com", "prefix-0.example.com", true},
		{"prefix-[0-9].example.com", "prefix-9.example.com", true},
		{"prefix-[0-9].example.com", "prefix-a.example.com", false},
		{"prefix-[0-9].example.com", "prefix-..example.com", false},
		{"prefix-[0-9].example.com", "prefix-10.example.com", false},
		// Literals and classes combine, here for 10-19.
		{"prefix-1[0-9].example.com", "prefix-10.example.com", true},
		{"prefix-1[0-9].example.com", "prefix-19.example.com", true},
		{"prefix-1[0-9].example.com", "prefix-1.example.com", false},
		{"prefix-1[0-9].example.com", "prefix-20.example.com", false},
		{"prefix-1[0-9].example.com", "prefix-100.example.com", false},
		// Three letters. Matching ignores case, so uppercase matches too.
		{"prefix-[a-z][a-z][a-z].example.com", "prefix-abc.example.com", true},
		{"prefix-[a-z][a-z][a-z].example.com", "prefix-ABC.example.com", true},
		{"prefix-[a-z][a-z][a-z].example.com", "prefix-ab.example.com", false},
		{"prefix-[a-z][a-z][a-z].example.com", "prefix-abcd.example.com", false},
		{"prefix-[a-z][a-z][a-z].example.com", "prefix-ab1.example.com", false},
		{"prefix-[a-z][a-z][a-z].example.com", "prefix-a.c.example.com", false},
		{"*", "anything.example.com", true},
		{"*", "1.2.3.4", true},
		{"*", "", true},
		// Unicode case folding must not make a different IDNA name match.
		{"api.github.com", "api.g\u0130thub.com", false},
		{"*.github.com", "api.g\u0130thub.com", false},
	}

	for _, tt := range tests {
		t.Run(fmt.Sprintf("%s/%s", tt.pattern, tt.name), func(t *testing.T) {
			require.Equal(t, tt.want, MatchGlob(tt.pattern, tt.name))
		})
	}
}

func TestStripPort(t *testing.T) {
	tests := []struct {
		host string
		want string
	}{
		{"example.com:8080", "example.com"},
		{"example.com", "example.com"},
		{"[::1]:8080", "::1"},
		{"[::1]", "::1"},
		{"127.0.0.1:9090", "127.0.0.1"},
		{"127.0.0.1", "127.0.0.1"},
	}

	for _, tt := range tests {
		t.Run(tt.host, func(t *testing.T) {
			require.Equal(t, tt.want, StripPort(tt.host))
		})
	}
}

func TestMatcherRejectsNonCanonicalHosts(t *testing.T) {
	m, err := New([]string{"*.allowed.example", "api.github.com", "*"}, []string{"0.0.0.0/0", "::/0"})
	require.NoError(t, err)

	cases := []string{
		"::ffff:127.0.0.1%x.allowed.example",
		"::1%x.allowed.example",
		"fe80::1%eth0",
		"api.g\u0130thub.com",
		"b\u00fccher.allowed.example",
	}
	for _, host := range cases {
		t.Run(host, func(t *testing.T) {
			require.False(t, m.Matches(host))
		})
	}

	require.True(t, m.Matches("x.allowed.example"))
	require.True(t, m.Matches("::1"))
}
