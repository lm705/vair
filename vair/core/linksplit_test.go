package core

import (
	"testing"
	"vair/internal/link"
)

// A scheme inside a config's QUERY is the value of a parameter, not the start of
// another config. Both shapes here are real subscription entries, and cutting at
// the inner scheme wrecked each in its own way.
func TestASchemeInsideAQueryIsNotAnotherConfig(t *testing.T) {
	// A worker link carrying its upstream in the path: cut at "socks5://", it
	// became a vless with an empty path plus an imaginary socks5 proxy that
	// carried the first one's name.
	worker := "vless://656bb400@104.18.34.21:8443?path=/socks5://128.140.46.169:13482" +
		"&security=tls&type=ws&sni=socks5.revil-time3.workers.dev#%E2%98%81%EF%B8%8F%20Anycast"
	if got := link.SplitConfigURLs(worker); len(got) != 1 || got[0] != worker {
		t.Errorf("worker link split into %d parts: %q", len(got), got)
	}
	// An ECH parameter naming a DoH server: cut at "https://", the config lost
	// its fragment and imported nameless.
	ech := "vless://a78e7841@13.212.82.58:2000?path=%2F%40Marisa_kristi&security=tls&type=ws" +
		"&ech=cloudflare-ech.com+https://dns.alidns.com/dns-query#%E2%98%81%EF%B8%8F%20Anycast"
	got := link.SplitConfigURLs(ech)
	if len(got) != 1 || got[0] != ech {
		t.Fatalf("ech link split into %d parts: %q", len(got), got)
	}
	if es := parseConfigLines(ech); len(es) != 1 || es[0].Name != "☁️ Anycast" {
		t.Errorf("parsed name = %q, want the fragment", es[0].Name)
	}
}
