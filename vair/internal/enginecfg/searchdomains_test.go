package enginecfg

import (
	"regexp"
	"testing"
)

// A site's name with the network's search domain after it is told from a name of
// the local network, and is asked of nobody or through the VPN.
func TestSearchedSiteNames(t *testing.T) {
	const none, vpn, others = "NXDOMAIN", "dns-remote", ""
	home := &Session{}
	office := &Session{SearchDomains: []string{"Office.local.", "corp.example.com", "lan", ".", "corp.example.com"}}
	for _, c := range []struct{ name, home, office string }{
		{"www.example.com.lan", none, none},
		{"example.co.uk.home.arpa", none, none},
		{"example.xn--p1ai.lan", none, none},
		{"example.com.localdomain", none, none},
		{"example.com.office.local", others, none},
		{"www.example.org.corp.example.com", others, vpn},
		{"printer.lan", others, others},
		{"com.lan", others, others},
		{"nas.attic.lan", others, others},
		{"dc1.office.local", others, others},
		{"db.prod.internal", others, others},
		{"1.1.168.192.in-addr.arpa", others, others},
		{"www.example.com", others, others},
		{"wiki.corp.example.com", others, others},
	} {
		for s, want := range map[*Session]string{home: c.home, office: c.office} {
			got := others
			for _, r := range s.dnsSearchedSiteRules(vpn) {
				r := r.(map[string]interface{})
				if regexp.MustCompile(r["domain_regex"].([]string)[0]).MatchString(c.name) {
					if got, _ = r["server"].(string); r["action"] == "predefined" {
						got = r["rcode"].(string)
					}
					break
				}
			}
			if got != want {
				t.Errorf("%s (search %q): %q, want %q", c.name, s.SearchDomains, got, want)
			}
		}
	}
}

// The rules stand ahead of the ones that would tell the name, in every mode that
// looks the sites' names up through the VPN.
func TestSearchedSitesComeFirst(t *testing.T) {
	for _, mode := range []string{"proxy_all", "bypass_countries", "only_blocked", "only_blocked_cn", "only_selected"} {
		s := &Session{Mode: mode, Countries: []string{"ru"}, LeakProtection: true, SearchDomains: []string{"isp.example.ru"},
			Direct: []string{"example.ru"}, Proxy: []string{"example.com"}}
		first := -1
		for i, r := range s.singboxDNS(true, false)["rules"].([]interface{}) {
			r := r.(map[string]interface{})
			if r["rcode"] == "NXDOMAIN" {
				first = i
			} else if r["server"] == "dns-local" || r["server"] == "dns-direct" {
				if first < 0 {
					t.Errorf("%s: rule %d comes before the made-up names: %v", mode, i, r)
				}
				break
			}
		}
		if first < 0 {
			t.Errorf("%s: no rule for the made-up names", mode)
		}
	}
}
