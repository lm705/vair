package enginecfg

import (
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
)

// singboxDNS returns the sing-box "dns" configuration block.
//
// without leak protection (leakProtect=false): the names of the sites that go
// through the tunnel are answered by "dns-local", the system resolver, outside
// the tunnel; everything else is as below — static hosts, local names, Direct
// DNS for the names that go direct, the address strategy. No strict_route
// either, so Windows may also ask the other adapters' resolvers itself.
//
// protected mode (leakProtect=true): three real DNS servers plus an
// optional FakeIP server used via rule (never as `final`).
//
//   - dns-direct (plain UDP, no detour) — for bypass traffic
//     (geosite-ru, custom direct domains), and the engine's default
//     domain resolver for what it dials directly. No `detour: direct`
//     here: in sing-box 1.13+ that errors out as "detour to an empty
//     direct outbound makes no sense". Without a detour, sing-box dials
//     the IP through OS routing, with its own internal carve-out from
//     the strict_route WFP filter that blocks UDP/53 for other
//     processes.
//   - dns-remote (DoH over proxy) — for tunnelled traffic when
//     FakeIP is disabled, AND always as the `final` server so any
//     non-A/AAAA query (PTR, MX, SRV…) gets a real answer through
//     the tunnel. FakeIP cannot be `final` — sing-box 1.13+ rejects
//     that with "default server cannot be fakeip".
//   - dns-fakeip (FakeIP, optional) — used only via a rule that
//     matches `query_type` A/AAAA. Returns 198.18.0.0/15 pseudo-
//     addresses immediately; real resolution happens once the
//     connection is dialled through the proxy.
//
// Rule ordering (matters) — the order routing applies the same lists in:
//  1. Static hosts (predefined map) — highest priority.
//     1a. Names only the local network knows → dns-local.
//  2. The without-VPN list → dns-direct.
//  3. In bypass_countries: the through-VPN list → dns-remote, then the
//     bypassed countries → dns-direct.
//  4. If FakeIP enabled: A/AAAA → dns-fakeip.
//  5. Everything else falls through to `final = dns-remote`.
func (s *Session) singboxDNS(leakProtect, useFakeIP bool) map[string]interface{} {
	// only_blocked has the INVERSE policy: resolve everything directly by default,
	// and only blocked-in-RU domains through the tunnel (so they get a clean,
	// un-poisoned IP). Independent of the leak-protection toggle.
	// The modes whose traffic goes direct unless a list says otherwise resolve
	// that way too: the provider-side resolver by default, the tunnel only for
	// the names on the lists. Resolving everything through the tunnel — what the
	// China and selected-sites modes did — gave sites that are then reached
	// directly the addresses a resolver abroad hands out.
	switch s.Mode {
	case "only_blocked":
		return s.singboxDNSDirect(nil, []string{"geosite-ru-blocked"})
	case "only_blocked_cn":
		return s.singboxDNSDirect(s.gfwDomains(), nil)
	case "only_selected":
		return s.singboxDNSDirect(nil, nil)
	}
	// Leak protection decides one thing: whether the names of sites that go
	// through the tunnel are resolved through it (dns-remote, or FakeIP) or by
	// the system resolver, outside it. It used to decide everything — off meant
	// a module with the system resolver alone — so with it off Direct DNS and
	// the static hosts did nothing in these two modes, although neither has
	// anything to do with a leak: the names Direct DNS answers go around the
	// tunnel anyway. Nor did the IPv6 strategy apply, and with IPv6 blocked the
	// machine was handed AAAA answers for addresses the tunnel then refused
	// mid-handshake (curl: SSL connect error on every dual-stack site).
	if !leakProtect {
		servers := []interface{}{
			map[string]interface{}{"tag": "dns-local", "type": "local"},
			s.directDNSServer(),
		}
		m := map[string]interface{}{
			"servers":  servers,
			"rules":    s.dnsDirectRules(&servers, "dns-local"),
			"final":    "dns-local",
			"strategy": s.dnsStrategy(),
		}
		m["servers"] = servers
		s.withIndependentCache(m)
		return m
	}

	servers := []interface{}{
		// The system resolver, for the names only the local network knows
		// (dnsLocalNames) and for nothing else.
		map[string]interface{}{"tag": "dns-local", "type": "local"},
		// No bootstrap server: the VPN server's name is resolved by Vair
		// before the engine starts (lookupBootstrap, over DoH), and the
		// engine's own direct lookups go to Direct DNS.
		// Direct: for the names that go around the tunnel.
		s.directDNSServer(),
		// Remote: DoH through the proxy outbound. Always present
		// (acts as `final`) regardless of FakeIP setting.
		s.remoteDNSServer(),
	}

	if useFakeIP {
		fake := map[string]interface{}{
			"tag":         "dns-fakeip",
			"type":        "fakeip",
			"inet4_range": "198.18.0.0/15",
		}
		// A v6 pool only when the tunnel carries v6: a fake address nothing
		// routes is an address nothing can connect to.
		if s.IPv6 == IPv6Tunnel {
			fake["inet6_range"] = IPv6FakeRange
		}
		servers = append(servers, fake)
	}

	// 1. Static hosts, 2. the names that go direct — the same in both
	// branches, see dnsDirectRules.
	rules := s.dnsDirectRules(&servers, "dns-remote")

	// 3. FakeIP for the common case: A/AAAA queries for tunnelled
	// hostnames. Must be a rule, not final — sing-box rejects fakeip
	// in the final slot.
	//
	// Ahead of it, the names a fake answer breaks. A fake address is a promise
	// that the tunnel will carry whatever is sent there, and for these the
	// tunnel is the wrong place or no place at all: the connectivity probes
	// Windows uses to decide whether it is behind a captive portal, the clock
	// (time.*, ntp) which cannot be set through an address that does not
	// resolve until something connects to it, the LAN suffixes, and wpad —
	// where a fake answer sends the machine to fetch its proxy configuration
	// from an address in the fake range. Such a list is standard practice and
	// ours had none, so switching FakeIP on quietly broke all of it.
	//
	// Not the probe URL AUTO uses (www.gstatic.com): that one is supposed to
	// go through the tunnel — measuring it anywhere else measures nothing.
	//
	// Local names are not among them: dnsLocalRule has already sent those to
	// the system resolver.
	if useFakeIP {
		rules = append(rules,
			map[string]interface{}{
				"domain_suffix": fakeIPExcluded,
				"server":        "dns-direct",
			},
			map[string]interface{}{
				"query_type":  []string{"A", "AAAA"},
				"server":      "dns-fakeip",
				"rewrite_ttl": fakeIPTTL,
			},
		)
	}

	m := map[string]interface{}{
		"servers": servers,
		"rules":   rules,
		"final":   "dns-remote",
		// ipv4_only unless v6 goes through the tunnel, in which case AAAA is
		// allowed but A is still preferred: most of the web is reachable both
		// ways and the v4 path is the one we know works.
		"strategy": s.dnsStrategy(),
	}
	s.withIndependentCache(m)
	return m
}

// dnsDirectRules is what Vair answers itself whether or not leak protection is
// on: the static hosts (a server of their own, added to servers), and the names
// that go around the tunnel anyway — the countries a bypass mode leaves direct
// and the without-VPN list — through Direct DNS. Neither is a leak: the first
// never leaves the machine, the second is traffic that does not use the tunnel.
//
// In the order routing applies the same lists (singboxRules): without
// VPN, then through VPN, then the countries. A site on both user lists goes
// direct, so its name does too; a through-VPN site in a bypassed country's zone
// goes through the tunnel, so its name goes to tunnelled — the server the
// module answers the tunnelled names with — instead of Direct DNS, which would
// hand it to the provider.
func (s *Session) dnsDirectRules(servers *[]interface{}, tunnelled string) []interface{} {
	rules := []interface{}{}

	// 1. Static hosts: hard-coded answers, checked before everything via
	// sing-box's "hosts" DNS server type. One server with a predefined
	// map is more efficient than one server per host.
	if hosts := s.StaticHosts; len(hosts) > 0 {
		predefined := make(map[string]interface{}, len(hosts))
		var domainList []string
		for domain, ip := range hosts {
			predefined[domain] = []string{ip}
			domainList = append(domainList, domain)
		}
		*servers = append(*servers, map[string]interface{}{
			"tag":        "dns-hosts",
			"type":       "hosts",
			"predefined": predefined,
		})
		rules = append(rules, map[string]interface{}{
			"domain": domainList,
			"server": "dns-hosts",
		})
	}

	// 1a. The names only the local network knows.
	rules = append(rules, dnsLocalRule())

	// 1b. The tunnel check's name, the way tunnelled names resolve: the route
	// takes it through the tunnel ahead of every list below (CheckTarget).
	if r := s.checkDNSRule(tunnelled); r != nil {
		rules = append(rules, r)
	}

	// The through-VPN list goes ahead of the lists below when the rule order
	// checks it first (rule_order.go): its sites go through the tunnel, so
	// their names must not be looked up outside it. Resolved as the bypass modes
	// resolve that list further down.
	order := s.ruleOrder()
	proxyListDNS := func() []interface{} {
		return dnsListRules(s.proxyNames(), tunnelled)
	}
	proxyFirst := ruleListBefore(order, ruleOrderProxy, ruleOrderDirect)
	if proxyFirst {
		rules = append(rules, proxyListDNS()...)
	}

	// 2. The without-VPN list.
	rules = append(rules, dnsListRules(s.directNames(), "dns-direct")...)

	// Or only ahead of the DPI sites, which keep their place after the block
	// list.
	if !proxyFirst && ruleListBefore(order, ruleOrderProxy, ruleOrderBlock) {
		rules = append(rules, proxyListDNS()...)
	}

	// 2a. The DPI-bypass list resolves outside the tunnel too: these names go
	// around it (singboxRules), so a
	// FakeIP answer would route them into it, and an answer from the far side of
	// the VPN would point them at a server near the VPN instead of near the
	// user. Over DoH to a public resolver, straight from this machine
	// (bypassDNSServer), unless the user chose Direct DNS: a plain answer for a
	// blocked site is what a provider forges.
	if domains := s.BypassSites; len(domains) > 0 {
		server := "dns-direct"
		if d := s.bypassDNSServer(); d != nil {
			*servers = append(*servers, d)
			server = "dns-dpi"
		}
		rules = append(rules, dnsListRules(domains, server)...)
	}

	// 3. The countries a bypass mode leaves direct — the country's zone and its
	// site list, matched the way routing matches them — so a site reached
	// directly is looked up by a resolver where the user is. The through-VPN
	// list goes first, as it does in the route.
	if s.Mode == "bypass_countries" {
		if ccs := s.Countries; len(ccs) > 0 {
			// The through-VPN names come before the countries, as in the route,
			// to the tunnelled resolver.
			rules = append(rules, dnsListRules(s.proxyNames(), tunnelled)...)
			rules = append(rules, dnsListRules(s.listDomains(), tunnelled)...)
			rules = append(rules, map[string]interface{}{"domain_suffix": ccs, "server": "dns-direct"})
			var sets []string
			for _, cc := range ccs {
				if s.hasRuleSet("geosite-" + cc + ".srs") {
					sets = append(sets, "geosite-"+cc)
				}
			}
			if len(sets) > 0 {
				rules = append(rules, map[string]interface{}{"rule_set": sets, "server": "dns-direct"})
			}
		}
	}

	return rules
}

// dnsLocalNames are the names only the local network can answer: the suffixes
// home routers and company networks use, and the reverse zones of the private
// and link-local ranges. They go to the system resolver — the router, or the
// company's — and to nothing else. They used to go wherever the module's other
// names went, which with leak protection on was the Remote DNS: a public
// resolver that cannot answer "printer.lan" and was told the names and the
// addresses of the network the user sits in, one lookup at a time (Windows
// asks for the names of the private addresses it sees on its own).
//
// Only the private reverse zones, not all of in-addr.arpa: the reverse lookup of
// a public address says which address one is talking to, and that belongs in
// the tunnel like the forward one.
var dnsLocalNames = func() []string {
	names := []string{
		"lan", "local", "home", "internal", "localdomain", "home.arpa",
		"10.in-addr.arpa", "168.192.in-addr.arpa", "254.169.in-addr.arpa",
		// fc00::/7 and fe80::/10
		"c.f.ip6.arpa", "d.f.ip6.arpa", "8.e.f.ip6.arpa", "9.e.f.ip6.arpa", "a.e.f.ip6.arpa", "b.e.f.ip6.arpa",
	}
	for i := 16; i <= 31; i++ { // 172.16.0.0/12
		names = append(names, fmt.Sprintf("%d.172.in-addr.arpa", i))
	}
	return names
}()

// dnsLocalRule sends the local names to the system resolver ("dns-local", which
// every module has).
func dnsLocalRule() map[string]interface{} {
	return map[string]interface{}{"domain_suffix": dnsLocalNames, "server": "dns-local"}
}

// dnsListRules turns one of the user's rule lists into DNS rules that send its
// names to server, matched the way routing matches the same list (classifyRules
// and singboxListRules): a plain entry by suffix, full: exactly, regexp: by the
// expression. The raw entries used to go in as suffixes, so "full:" and
// "regexp:" entries matched nothing and their names were resolved by whatever
// came next. IP entries are left out — a query has no address to match — and
// so are geosite: categories, which the route leaves out too.
func dnsListRules(entries []string, server string) []interface{} {
	b := classifyRules(entries).withoutConditions() // a query has a name, not a port
	b.sIPs = nil
	rules := singboxListRules(b, "", false)
	for _, r := range rules {
		m := r.(map[string]interface{})
		delete(m, "outbound")
		m["server"] = server
	}
	return rules
}

// withIndependentCache adds the per-server DNS cache key to a DNS block, on the
// engines that need to be told. See core's dnsIndependentCache for which
// those are and why it is not simply always written.
func (s *Session) withIndependentCache(m map[string]interface{}) {
	if s.IndependentCache {
		m["independent_cache"] = true
	}
}

// singboxDNSDirect is the DNS module for the direct-by-default modes
// (only_blocked, only_blocked_cn, only_selected). The names the mode tunnels —
// the user's "through VPN" lists plus tunnelled and the tunnelledSets rule sets
// (e.g. the blocked-in-RU list) — resolve through the proxy (dns-remote) so they
// get a clean, un-poisoned IP; everything else resolves directly (dns-direct,
// the final). No global FakeIP: the other names must resolve to their real
// direct IPs, and tunnelled traffic is still steered to the proxy by domain
// (sniff + the same lists, attached to the route by applySingboxMode).
func (s *Session) singboxDNSDirect(tunnelled, tunnelledSets []string) map[string]interface{} {
	servers := []interface{}{
		map[string]interface{}{"tag": "dns-local", "type": "local"},
		s.directDNSServer(),
		s.remoteDNSServer(), // dns-remote (DoH through the proxy outbound)
	}
	// The tunnelled names resolve through the tunnel (dns-remote: a real IP
	// reached over the proxy). Everything else resolves direct (the final).
	tunServer := "dns-remote"
	rules := []interface{}{}
	// Static hosts win first.
	if hosts := s.StaticHosts; len(hosts) > 0 {
		predefined := make(map[string]interface{}, len(hosts))
		var domainList []string
		for domain, ip := range hosts {
			predefined[domain] = []string{ip}
			domainList = append(domainList, domain)
		}
		servers = append(servers, map[string]interface{}{
			"tag": "dns-hosts", "type": "hosts", "predefined": predefined,
		})
		rules = append(rules, map[string]interface{}{"domain": domainList, "server": "dns-hosts"})
	}
	// The names only the local network knows: to the system resolver, not to
	// the public one that is this module's default.
	rules = append(rules, dnsLocalRule())
	// The tunnel check's name through the tunnel, as its route goes, ahead of
	// the direct lists and the DPI sites (CheckTarget).
	if r := s.checkDNSRule(tunServer); r != nil {
		rules = append(rules, r)
	}
	// Unless the rule order checks the through-VPN list first (rule_order.go):
	// then its names go ahead, through the tunnel, as its sites do.
	order := s.ruleOrder()
	proxyFirst := ruleListBefore(order, ruleOrderProxy, ruleOrderDirect)
	if proxyFirst {
		rules = append(rules, dnsListRules(s.proxyNames(), tunServer)...)
	}
	// The without-VPN list wins over every list below, as it does in the
	// route: a site on it and on the blocked list is reached directly, so its
	// name is looked up directly too, not abroad through the tunnel.
	rules = append(rules, dnsListRules(s.directNames(), "dns-direct")...)
	// Or ahead of the DPI sites only, which keep their place after the block
	// list.
	if !proxyFirst && ruleListBefore(order, ruleOrderProxy, ruleOrderBlock) {
		rules = append(rules, dnsListRules(s.proxyNames(), tunServer)...)
	}
	// The DPI-bypass sites likewise, and ahead of the tunnelled lists for the
	// same reason: a site on both — a blocked one the bypass was aimed at — is the
	// bypass's while it runs. It leaves directly, so its name is looked up
	// directly. Over DoH, as in the other modes (bypassDNSServer): these modes
	// used to send them to Direct DNS in plain, which «DNS for these sites» said
	// they did not — seen from outside the VM, discord.com asked of 77.88.8.8
	// over UDP.
	if domains := s.BypassSites; len(domains) > 0 {
		server := "dns-direct"
		if d := s.bypassDNSServer(); d != nil {
			servers = append(servers, d)
			server = "dns-dpi"
		}
		rules = append(rules, dnsListRules(domains, server)...)
	}
	// What the mode sends through the tunnel is resolved through it too: the
	// manual and URL "through VPN" lists, the mode's own list, and the check-IP
	// service, which every one of these modes routes through the tunnel.
	rules = append(rules, dnsListRules(s.proxyNames(), tunServer)...)
	rules = append(rules, dnsListRules(s.listDomains(), tunServer)...)
	proxyDomains := append([]string(nil), tunnelled...)
	if h := s.CheckIPHost; h != "" {
		proxyDomains = append(proxyDomains, h)
	}
	if len(proxyDomains) > 0 {
		rules = append(rules, map[string]interface{}{"domain_suffix": proxyDomains, "server": tunServer})
	}
	for _, set := range tunnelledSets {
		rules = append(rules, map[string]interface{}{"rule_set": set, "server": tunServer})
	}
	m := map[string]interface{}{
		"servers":  servers,
		"rules":    rules,
		"final":    "dns-direct",
		"strategy": s.dnsStrategy(),
	}
	s.withIndependentCache(m)
	return m
}

// reconcileDNSRuleSets makes sure every rule-set a DNS rule names is one the
// route actually attaches.
//
// The two halves are decided by different things, and nothing was keeping them
// in step: a DNS rule follows a SETTING ("Russian sites directly"), while the
// attached sets follow the ROUTING MODE. Turn the setting on in a mode that
// attaches none of them — "everything through the VPN", "only selected sites" —
// and the engine refuses to start at all:
//
//	FATAL start service: initialize DNS rule[0]: rule-set not found: geosite-ru
//
// A set the machine has a file for is attached here; one it does not takes its
// DNS rule down with it, because a dangling path is the same FATAL by another
// route.
func (s *Session) reconcileDNSRuleSets(route, dns map[string]interface{}) {
	rules, _ := dns["rules"].([]interface{})
	if len(rules) == 0 {
		return
	}
	sets, _ := route["rule_set"].([]interface{})
	attached := make(map[string]bool, len(sets))
	for _, raw := range sets {
		if m, ok := raw.(map[string]interface{}); ok {
			if tag, _ := m["tag"].(string); tag != "" {
				attached[tag] = true
			}
		}
	}
	kept := make([]interface{}, 0, len(rules))
	for _, raw := range rules {
		m, ok := raw.(map[string]interface{})
		if !ok {
			kept = append(kept, raw)
			continue
		}
		tag, _ := m["rule_set"].(string)
		if tag == "" || attached[tag] {
			kept = append(kept, raw)
			continue
		}
		if !s.hasRuleSet(tag + ".srs") {
			Logf("warning", "dns: rule set %s is not on this machine — its DNS rule is left out", tag)
			continue
		}
		sets = append(sets, map[string]interface{}{
			"type": "local", "tag": tag, "format": "binary", "path": s.ruleSetPath(tag + ".srs"),
		})
		attached[tag] = true
		kept = append(kept, raw)
	}
	dns["rules"] = kept
	if len(sets) > 0 {
		route["rule_set"] = sets
	}
}

// fakeIPExcluded are the domain suffixes that must resolve to a real address
// even when FakeIP is on. See the rule that uses it in singboxDNS.
var fakeIPExcluded = []string{
	// Local names are not here: dnsLocalRule sends them to the system resolver
	// ahead of this list. "arpa" was, and sent every reverse lookup — of the
	// public addresses the tunnel carries too — to the Direct DNS, around the
	// tunnel; a PTR query never gets a fake answer anyway (A/AAAA only).
	//
	// Proxy auto-discovery: a fake answer sends Windows to fetch a PAC file
	// from the fake range.
	"wpad",
	// Windows' own captive-portal and connectivity probes.
	"msftconnecttest.com", "msftncsi.com",
	// The clock. NTP over a fake address is a clock that never sets.
	"ntp.org", "time.windows.com", "time.apple.com",
	"time.nist.gov", "time.cloudflare.com", "time.google.com",
}

// fakeIPTTL is how long a placeholder answer may be kept, in seconds.
//
// The placeholders are handed out afresh by every engine — every connection,
// every switch AUTO makes — and the same address soon stands for another name.
// With the default ten minutes, a name a program had cached went on pointing at
// the address it had in the last session: harmless for the web, where the
// engine reads the real name from TLS or the Host header, but a connection
// that carries no name — SSH, RDP, a game over UDP — went to whatever the
// address now stands for. A few seconds make that window as short. The
// lookups it costs are answered by the engine itself, on this machine.
//
// Not by keeping the table on disk across sessions, which sing-box can do:
// that file would be a list of the sites visited.
const fakeIPTTL = 5

// The Direct and Remote DNS a session has when nothing else is set.
const (
	DefaultDirectDNS = "77.88.8.8"
	DefaultRemoteDNS = "https://1.1.1.1/dns-query"
)

// DirectDNSAddress is the address a Direct DNS setting names.
func DirectDNSAddress(setting string) string {
	return PlainDNSAddress("direct", setting, DefaultDirectDNS)
}

// DirectDNSSystem is the Direct DNS value that means "the system resolver" —
// the provider's or the router's, whatever this machine is set to use. The one
// choice that resolves names only the local network knows (printer.lan, a
// company's internal domains) and that gives a CDN's answer for where the user
// actually is; a public resolver can do neither.
const DirectDNSSystem = "system"

// directDNSServer is the dns-direct server: plain UDP to the address set, or
// the system resolver when that is what was chosen.
func (s *Session) directDNSServer() map[string]interface{} {
	if strings.EqualFold(s.DirectDNS, DirectDNSSystem) {
		return map[string]interface{}{"tag": "dns-direct", "type": "local"}
	}
	return map[string]interface{}{"tag": "dns-direct", "type": "udp", "server": DirectDNSAddress(s.DirectDNS)}
}

// bypassDNSServer is the resolver for the DPI-bypass sites' names: DoH to
// a public resolver by address — no name to resolve first, and the certificate
// of each covers the address — with no detour, so the query leaves directly,
// like the sites themselves. Nil when the user chose Direct DNS instead.
func (s *Session) bypassDNSServer() map[string]interface{} {
	addr, port, path, ok := BypassDoH(s.BypassDNS)
	if !ok {
		return nil
	}
	d := map[string]interface{}{"tag": "dns-dpi", "type": "https", "server": addr}
	if port != 0 {
		d["server_port"] = port
	}
	if path != "/dns-query" {
		d["path"] = path
	}
	return d
}

// The DoH resolvers offered for the bypass sites' names, by the value stored in
// DPIDNS. Each answers DoH at its own address. Quad9 is the default: Cloudflare,
// the default before, is slowed down in Russia at times (the bootstrap default
// left it for the same reason), and a name that cannot be looked up is a site
// that does not open.
var bypassDoHPresets = map[string]string{
	"":           "9.9.9.9",
	"quad9":      "9.9.9.9",
	"cloudflare": "1.1.1.1",
	"google":     "8.8.8.8",
	"adguard":    "94.140.14.14",
}

// BypassDoH is where the bypass sites' names are asked: a resolver's
// address, its port (0 for 443) and the path of its DoH endpoint; ok is false
// for Direct DNS. An own value is an address ("9.9.9.9", "[2620:fe::fe]") or an
// https URL whose host is an address; anything else — a name would need a
// resolver of its own first — falls back to the default, and the log says so.
func BypassDoH(setting string) (addr string, port int, path string, ok bool) {
	v := setting
	if v == "direct" {
		return "", 0, "", false
	}
	if ip, ok := bypassDoHPresets[v]; ok {
		return ip, 0, "/dns-query", true
	}
	if a, err := netip.ParseAddr(strings.Trim(v, "[]")); err == nil {
		return a.String(), 0, "/dns-query", true
	}
	if u, err := url.Parse(v); err == nil && u.Scheme == "https" {
		if a, err := netip.ParseAddr(u.Hostname()); err == nil {
			path = u.Path
			if path == "" || path == "/" {
				path = "/dns-query"
			}
			if p := u.Port(); p != "" {
				if n, err := strconv.Atoi(p); err == nil && n > 0 && n < 65536 && n != 443 {
					port = n
				}
			}
			return a.String(), port, path, true
		}
	}
	Logf("warning", "DNS for the DPI-bypass sites: %q is not an address or an https URL with an address — using Quad9", v)
	return bypassDoHPresets[""], 0, "/dns-query", true
}

// PlainDNSAddress is the address a plain-UDP DNS slot can use: an IP address,
// taken out of a URL if one was written. A name is not usable there — resolving
// it would need a resolver of its own, and sing-box refuses to start on it — so
// a value that is not an address falls back to the default, and the log says
// which setting was ignored, rather than the tunnel failing to come up.
func PlainDNSAddress(slot, v, def string) string {
	host := stripURLToHost(v)
	if host == "" {
		return def
	}
	if net.ParseIP(host) == nil {
		Logf("warning", "DNS: the %s server %q is not an IP address — using %s", slot, v, def)
		return def
	}
	return host
}

// stripURLToHost extracts the host part of a URL or returns the input
// unchanged if it's already a bare host. Used because the bootstrap
// slot is plain UDP — even if the user enters "https://9.9.9.9/dns-
// query" we want just "9.9.9.9".
func stripURLToHost(v string) string {
	v = strings.TrimSpace(v)
	if v == "" {
		return ""
	}
	if !strings.Contains(v, "://") {
		// Already bare. Strip any trailing path/port — we want only host.
		if i := strings.IndexAny(v, ":/"); i >= 0 {
			return v[:i]
		}
		return v
	}
	// Has scheme. Parse and take Host (which excludes port; that's fine
	// for UDP DNS since we only support the standard :53).
	u, err := url.Parse(v)
	if err != nil {
		return ""
	}
	h := u.Hostname()
	return h
}

// remoteDNSServer constructs the sing-box server-config map for
// the remote DNS slot. Accepts plain IP, IP with scheme, or full DoH
// URL — sing-box server types are picked accordingly.
func (s *Session) remoteDNSServer() map[string]interface{} {
	v := strings.TrimSpace(s.RemoteDNS)
	base := map[string]interface{}{
		"tag":    "dns-remote",
		"detour": "proxy",
	}
	if strings.HasPrefix(v, "https://") {
		base["type"] = "https"
		// sing-box's "https" type needs a server hostname/IP, not a
		// full URL. Parse it apart.
		if u, err := url.Parse(v); err == nil {
			base["server"] = u.Hostname()
			if u.Path != "" && u.Path != "/" {
				base["path"] = u.Path
			}
		} else {
			base["server"] = v
		}
		return base
	}
	if strings.HasPrefix(v, "tls://") {
		base["type"] = "tls"
		base["server"] = strings.TrimPrefix(v, "tls://")
		return base
	}
	// Default: plain UDP.
	base["type"] = "udp"
	base["server"] = stripURLToHost(v)
	if base["server"] == "" {
		base["server"] = "1.1.1.1"
	}
	return base
}
