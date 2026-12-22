package link

import "testing"

// What the splitting is FOR still works: configs really do arrive glued
// together, and they meet at a fragment or at whitespace.
func TestConfigsRunTogetherStillSplit(t *testing.T) {
	for _, tc := range []struct {
		line string
		want int
	}{
		{"ss://YWVzOjEyMw@1.2.3.4:8388#firstvmess://eyJhZGQiOiIxLjIuMy40In0=", 2},
		{"trojan://p@h1:443?sni=a.com#one trojan://p@h2:443?sni=b.com#two", 2},
		{"vless://u@h:443?type=tcp#one\tvless://u@h:444?type=tcp#two", 2},
		// A subscription URL after a config is still not a config.
		{"vless://u@h:443?type=tcp#name https://example.com/sub.txt", 1},
	} {
		if got := SplitConfigURLs(tc.line); len(got) != tc.want {
			t.Errorf("%q → %d configs, want %d: %q", tc.line, len(got), tc.want, got)
		}
	}
}
