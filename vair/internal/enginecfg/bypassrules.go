package enginecfg

import "strings"

// Where the DPI bypass's sites go: out directly, where the bypass acts on them,
// or through the VPN while it does not open them. The rules and the DNS read
// the same groups, in the same order.

// bypassGroup is a run of the bypass's sites that go the same way.
type bypassGroup struct {
	sites []string
	vpn   bool
}

func (g bypassGroup) outbound() string {
	if g.vpn {
		return "proxy"
	}
	return "direct"
}

// bypassGroups are the sites in the order their rules are checked. A rule covers
// the subdomains too, so a fallen site under a bypassed one goes ahead of it, and
// the other fallen ones after.
func (s *Session) bypassGroups() []bypassGroup {
	under, rest, _ := SitesUnder(s.FallenSites, s.BypassSites)
	var out []bypassGroup
	for _, g := range []bypassGroup{{under, true}, {s.BypassSites, false}, {rest, true}} {
		if len(g.sites) > 0 {
			out = append(out, g)
		}
	}
	return out
}

// bypassDNSRules are the DNS rules of the bypass's sites; the server of the
// direct ones is added to servers, tunnelled is the one for the fallen.
func (s *Session) bypassDNSRules(servers *[]interface{}, tunnelled string) []interface{} {
	var rules []interface{}
	for _, g := range s.bypassGroups() {
		server := tunnelled
		if !g.vpn {
			server = "dns-direct"
			if d := s.bypassDNSServer(); d != nil {
				*servers = append(*servers, d)
				server = "dns-dpi"
			}
		}
		rules = append(rules, dnsListRules(g.sites, server)...)
	}
	return rules
}

// SitesUnder splits sites into the subdomains of those in of and the rest;
// parents are the entries of of that have one.
func SitesUnder(sites, of []string) (under, rest []string, parents map[string]bool) {
	entries := make(map[string]string, len(of))
	for _, d := range of {
		entries[siteName(d)] = d
	}
	parents = map[string]bool{}
	for _, d := range sites {
		found := false
		name := siteName(d)
		for {
			_, up, ok := strings.Cut(name, ".")
			if !ok {
				break
			}
			if parent, is := entries[up]; is {
				found, parents[parent] = true, true
			}
			name = up
		}
		if found {
			under = append(under, d)
		} else {
			rest = append(rest, d)
		}
	}
	return under, rest, parents
}

// siteName is the host name of a list's entry.
func siteName(entry string) string {
	return strings.ToLower(strings.TrimPrefix(strings.TrimSpace(entry), "domain:"))
}
