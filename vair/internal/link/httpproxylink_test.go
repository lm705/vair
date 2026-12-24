package link

import "testing"

// The whole point of the shape test: no subscription may be read as a node, and
// the links people are actually handed as proxies must be.
func TestHTTPProxyLinkShape(t *testing.T) {
	proxies := []string{
		"http://user:pass@proxy.example:3128",
		"https://user:pass@proxy.example:443",
		"http://proxy.example:8080",
		"http://1.2.3.4:3128#work",
		"http://u:p@proxy.example:8080/",
		"https://1.2.3.4:8443?security=tls&sni=a.example",
	}
	subscriptions := []string{
		"https://raw.githubusercontent.com/user/repo/main/sub.txt",
		"http://example.com/sub",
		"https://example.com",
		"https://example.com/",
		"https://example.com:443",
		"http://example.com:80",
		"https://sub.example.com/api/v1/client/subscribe?token=abc123",
		"https://example.com:8443/list",
	}
	for _, p := range proxies {
		if !looksLikeHTTPProxyLink(p) {
			t.Errorf("proxy not recognised: %s", p)
		}
	}
	for _, sub := range subscriptions {
		if looksLikeHTTPProxyLink(sub) {
			t.Errorf("SUBSCRIPTION read as a proxy: %s", sub)
		}
	}
}

// And through the scanner, which is what a paste actually goes through.
func TestPastedListsAreSplitCorrectly(t *testing.T) {
	got := SplitConfigURLs("http://u:p@proxy.example:3128#work")
	if len(got) != 1 {
		t.Errorf("a pasted proxy gave %d configs: %q", len(got), got)
	}
	for _, sub := range []string{
		"https://raw.githubusercontent.com/user/repo/main/sub.txt",
		"https://sub.example.com/api/v1/client/subscribe?token=abc",
	} {
		if got := SplitConfigURLs(sub); len(got) != 0 {
			t.Errorf("subscription %q was scanned as %q", sub, got)
		}
	}
	// A real config whose NAME contains a URL must still be one config.
	line := "vless://u@example.com:443?type=tcp#see https://example.com/help"
	if got := SplitConfigURLs(line); len(got) != 1 {
		t.Errorf("a config with a link in its name split into %d: %q", len(got), got)
	}
}
