package core

import "testing"

// A scheme inside a config's QUERY is the value of a parameter, not the start of
// another config. Both shapes here are real subscription entries, and cutting at
// the inner scheme wrecked each in its own way.
func TestASchemeInsideAQueryIsNotAnotherConfig(t *testing.T) {
	// A worker link carrying its upstream in the path: cut at "socks5://", it
	// became a vless with an empty path plus an imaginary socks5 proxy that
	// carried the first one's name.
	worker := "vless://656bb400@104.18.34.21:8443?path=/socks5://128.140.46.169:13482" +
		"&security=tls&type=ws&sni=socks5.revil-time3.workers.dev#%E2%98%81%EF%B8%8F%20Anycast"
	if got := splitConfigURLs(worker); len(got) != 1 || got[0] != worker {
		t.Errorf("worker link split into %d parts: %q", len(got), got)
	}
	// An ECH parameter naming a DoH server: cut at "https://", the config lost
	// its fragment and imported nameless.
	ech := "vless://a78e7841@13.212.82.58:2000?path=%2F%40Marisa_kristi&security=tls&type=ws" +
		"&ech=cloudflare-ech.com+https://dns.alidns.com/dns-query#%E2%98%81%EF%B8%8F%20Anycast"
	got := splitConfigURLs(ech)
	if len(got) != 1 || got[0] != ech {
		t.Fatalf("ech link split into %d parts: %q", len(got), got)
	}
	if es := parseConfigLines(ech); len(es) != 1 || es[0].Name != "☁️ Anycast" {
		t.Errorf("parsed name = %q, want the fragment", es[0].Name)
	}
}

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
		if got := splitConfigURLs(tc.line); len(got) != tc.want {
			t.Errorf("%q → %d configs, want %d: %q", tc.line, len(got), tc.want, got)
		}
	}
}
