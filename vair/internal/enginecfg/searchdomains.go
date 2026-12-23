package enginecfg

import (
	_ "embed"
	"regexp"
	"slices"
	"strings"
)

// tldList is every top-level domain of the internet written in Latin letters,
// from the ICANN part of the Public Suffix List. The others are all "xn--…".
//
//go:embed tlds.txt
var tldList string

// homeSuffixes are the endings a home router gives its network. They count as
// the network's search domains whatever the system says: the computer may move
// to such a network with the tunnel up. Not "local" and "internal": a company's
// own names end in them ("dc1.office.local", "db.prod.internal"), and there it
// takes the search list to tell.
var homeSuffixes = []string{"lan", "home", "localdomain", "home.arpa"}

// dnsSearchedSiteRules are for a site's name with the network's search domain
// after it: "example.com.lan". The system's resolver — and nslookup, first of
// all — makes such names up when the site's own name is not found, a mistyped or
// a blocked one, and the rules after these would tell the site's name to the
// wrong one: as a name of the local network it went to the router in plain, as
// one no list knows to Direct DNS, though the site itself is on the VPN's list.
//
// Under a local ending the answer is "no such name", and nobody is asked. A host
// of the local network that looks the same ("git.dev.lan") is told apart by
// nothing; the static hosts, which come before these rules, name it. Under any
// other the name may exist, and is asked of tunnelled, the server of the names
// behind the VPN.
func (s *Session) dnsSearchedSiteRules(tunnelled string) []interface{} {
	local, public := slices.Clone(homeSuffixes), []string{}
	for _, d := range s.SearchDomains {
		d = strings.ToLower(strings.Trim(d, "."))
		switch {
		case d == "" || slices.Contains(local, d) || slices.Contains(public, d):
		case slices.ContainsFunc(dnsLocalNames, func(n string) bool { return d == n || strings.HasSuffix(d, "."+n) }):
			local = append(local, d)
		default:
			public = append(public, d)
		}
	}
	rules := []interface{}{map[string]interface{}{
		"domain_regex": []string{siteUnder(local)}, "action": "predefined", "rcode": "NXDOMAIN",
	}}
	if len(public) > 0 {
		rules = append(rules, map[string]interface{}{
			"domain_regex": []string{siteUnder(public)}, "server": tunnelled,
		})
	}
	return rules
}

// siteUnder is the expression for a site's name with one of the endings after it.
func siteUnder(endings []string) string {
	quoted := make([]string, len(endings))
	for i, d := range endings {
		quoted[i] = regexp.QuoteMeta(d)
	}
	return `\.(?:xn--[a-z0-9-]+|` + strings.Join(strings.Fields(tldList), "|") + `)\.(?:` + strings.Join(quoted, "|") + `)$`
}
