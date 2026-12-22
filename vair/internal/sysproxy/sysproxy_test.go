package sysproxy

import (
	"net"
	"strconv"
	"strings"
	"testing"
)

// What must never go through the proxy. The list used to say "172.16.*", which
// is one of the sixteen second octets in 172.16.0.0/12 — leaving 172.17 through
// 172.31 pointed at the proxy, the tunnel's own address among them.
func TestTheBypassListCoversEveryPrivateAddress(t *testing.T) {
	win := bypassWin(nil)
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
	for _, entry := range bypassUnix(nil) {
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
		t.Errorf("the unix list %v lost 172.16.0.0/12", bypassUnix(nil))
	}
	for _, want := range []string{"169.254.0.0/16"} {
		found := false
		for _, e := range bypassUnix(nil) {
			found = found || e == want
		}
		if !found {
			t.Errorf("the unix list %v is missing %s", bypassUnix(nil), want)
		}
	}
}

// Sites that go around the proxy are named with their subdomains, in each
// system's own spelling.
func TestSitesAreSkippedWithTheirSubdomains(t *testing.T) {
	sites := []string{"youtube.com", "sub.example.org"}
	if got, want := strings.Join(siteBypass(sites, true), " "), "youtube.com *.youtube.com sub.example.org *.sub.example.org"; got != want {
		t.Errorf("Windows skip list = %s, want %s", got, want)
	}
	if got, want := strings.Join(siteBypass(sites, false), " "), "youtube.com .youtube.com sub.example.org .sub.example.org"; got != want {
		t.Errorf("GNOME skip list = %s, want %s", got, want)
	}
}

// The skip list is bounded: a set of sites runs to hundreds of names and WinINET
// stops reading long before that.
func TestTheSiteListIsBounded(t *testing.T) {
	var many []string
	for i := 0; i < 400; i++ {
		many = append(many, "site-number-"+strings.Repeat("x", i%7)+strconv.Itoa(i)+".example.org")
	}
	got := siteBypass(many, true)
	if len(got) == 0 || len(got) >= 2*len(many) {
		t.Fatalf("want a bounded, non-empty list, got %d entries", len(got))
	}
	if n := len(strings.Join(got, ";")); n > siteBypassBudget+64 {
		t.Errorf("skip list is %d characters, over the budget of %d", n, siteBypassBudget)
	}
	if got[0] != many[0] {
		t.Errorf("the list does not start with the first site: %q", got[0])
	}
}
