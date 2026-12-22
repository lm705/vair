package core

import (
	"net"
	"strings"
	"testing"
)

// What must never go through the proxy. The list used to say "172.16.*", which
// is one of the sixteen second octets in 172.16.0.0/12 — leaving 172.17 through
// 172.31 pointed at the proxy, the tunnel's own address among them.
func TestTheBypassListCoversEveryPrivateAddress(t *testing.T) {
	win := bypassWin()
	matches := func(ip string) bool {
		for _, pat := range win {
			if !strings.HasSuffix(pat, "*") {
				continue
			}
			if strings.HasPrefix(ip, strings.TrimSuffix(pat, "*")) {
				return true
			}
		}
		return false
	}
	for _, ip := range []string{
		"127.0.0.1", "10.1.2.3", "192.168.1.1", "169.254.10.20",
		"172.16.0.1", "172.19.0.1", "172.20.30.40", "172.31.255.254",
	} {
		if !matches(ip) {
			t.Errorf("%s is not in the Windows bypass list %v", ip, win)
		}
	}
	// And nothing public is swept in with them.
	for _, ip := range []string{"8.8.8.8", "172.32.0.1", "1.1.1.1"} {
		if matches(ip) {
			t.Errorf("%s is being bypassed, which would send it around the proxy", ip)
		}
	}

	// The unix side says the same thing in prefixes, and every one must parse.
	var sawPrivate bool
	for _, entry := range bypassUnix() {
		if !strings.Contains(entry, "/") {
			continue
		}
		if _, _, err := net.ParseCIDR(entry); err != nil {
			t.Errorf("%q is not a prefix: %v", entry, err)
			continue
		}
		sawPrivate = sawPrivate || entry == "172.16.0.0/12"
	}
	if !sawPrivate {
		t.Errorf("the unix list %v lost 172.16.0.0/12", bypassUnix())
	}
	for _, want := range []string{"169.254.0.0/16"} {
		found := false
		for _, e := range bypassUnix() {
			found = found || e == want
		}
		if !found {
			t.Errorf("the unix list %v is missing %s", bypassUnix(), want)
		}
	}
}
