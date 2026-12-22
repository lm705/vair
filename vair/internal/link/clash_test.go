package link

import (
	"strings"
	"testing"
)

func TestClashBandwidth(t *testing.T) {
	for in, want := range map[interface{}]string{
		"30 Mbps": "30", "1 Gbps": "1000", "500 Kbps": "1", 100: "100", "2.5 Gbps": "2500", "": "", "fast": "",
	} {
		if got := clashMbps(in); got != want {
			t.Errorf("clashMbps(%v) = %q, want %q", in, got, want)
		}
	}
}

// Only a document whose top level has a "proxies:" list is Clash. A list of
// links that mentions the word stays a list of links.
func TestClashOnlyForClashDocuments(t *testing.T) {
	for _, s := range []string{
		"vless://" + e26UUID + "@1.2.3.4:443?type=tcp#proxies: 1\nvless://" + e26UUID + "@1.2.3.5:443#x",
		"  proxies:\n  - {name: a, type: ss}", // not at the top level
		"",
	} {
		if _, ok := ClashConfigsInText(s); ok {
			t.Errorf("read as Clash: %q", s)
		}
	}
	// A Clash document with nothing usable in it is still one: no links, and
	// nothing read from its lines either.
	links, ok := ClashConfigsInText("proxies:\n  - {name: s, type: snell, server: a.example.com, port: 1}\n")
	if !ok || len(links) != 0 {
		t.Errorf("snell-only document: %v %v", links, ok)
	}
}

// An entry that is reached through another proxy is left out: on its own it
// would be dialled directly, past the proxy that is there to hide it.
func TestClashChainedEntryIsLeftOut(t *testing.T) {
	links, ok := ClashConfigsInText("proxies:\n" +
		"  - {name: a, type: trojan, server: a.example.com, port: 443, password: pw, dialer-proxy: b}\n" +
		"  - {name: b, type: trojan, server: b.example.com, port: 443, password: pw}\n")
	if !ok || len(links) != 1 || !strings.Contains(links[0], "b.example.com") {
		t.Fatalf("read %v", links)
	}
}
