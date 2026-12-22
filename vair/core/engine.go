package core

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/netip"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"
)

// The configuration xray runs is put together in protocols.go:
//   buildXrayConfigForNode(n, httpPort, socksPort) dispatches on n.Kind and
//   stitches together xrayShell / xrayStreamSettings / xrayRoutingForProxy
//   plus the per-protocol xrayOutboundXxx builder.

// lanProxyInbounds returns HTTP+SOCKS inbounds that expose Vair's proxy on the
// Proxy-access address while a TUN connection is up, so another LAN device (a
// phone) can route through this PC's tunnel. Empty unless the TunShareProxy
// toggle is on. This traffic runs through the SAME route.rules as the TUN, so it
// gets identical routing (RU-direct, blocked-through-VPN, custom domains…).
//
// Both listeners honour the USER-FACING proxy credentials (proxyHttpCreds /
// proxySocksCreds), so what the user enters in Settings → Local proxy →
// Authentication is exactly what a phone enters in Telegram: no auth when the
// toggle is off, the chosen login/password when it's on. Previously SOCKS was hard-wired to the internal
// per-launch random password (unusable, since it's shown nowhere) and HTTP had
// no auth at all. Bind + ports come from settings.
func lanProxyInbounds() []interface{} {
	if !tunShareProxyEnabled() {
		return nil
	}
	httpPort, socksPort := currentProxyPorts()
	bind := proxyBindHost()

	httpIn := map[string]interface{}{
		"type": "http", "tag": "http-lan",
		"listen": bind, "listen_port": httpPort,
	}
	if hu, hp := proxyHttpCreds(); hu != "" {
		httpIn["users"] = singboxInboundUsers(hu, hp)
	}

	socksIn := map[string]interface{}{
		"type": "socks", "tag": "socks-lan",
		"listen": bind, "listen_port": socksPort,
	}
	if su, sp := proxySocksCreds(); su != "" {
		socksIn["users"] = singboxInboundUsers(su, sp)
	}

	return []interface{}{httpIn, socksIn}
}

// singboxInboundUsers builds the sing-box inbound `users` list (Basic auth for
// http, username/password for socks) for a single credential pair.
func singboxInboundUsers(user, pass string) []interface{} {
	return []interface{}{
		map[string]interface{}{"username": user, "password": pass},
	}
}

func buildHybridTUNConfig(ifaceName, serverIP string, xrayHTTPPort, xraySocksPort int, blockQUIC bool) map[string]interface{} {
	// Hybrid TUN: sing-box routes traffic, xray handles VLESS protocol.
	//
	// Two protections, each complete on its own (see settings docs):
	//
	//   - DNSLeakProtection (leakProtect): the names of the sites behind the
	//     tunnel are resolved through it (see buildDNSBlock), AND nothing else
	//     on the machine can ask a resolver outside it. The second half is
	//     strict_route, which on Windows is exactly that and nothing more: WFP
	//     filters that let the engine and the TUN adapter through and stop
	//     port 53 everywhere else. Without it Windows sends every lookup to the
	//     physical adapter's resolver as well, in parallel — a trace of the
	//     adapter showed the tunnelled names reaching the provider's resolver
	//     with protection on — so the switch promised what it did not keep
	//     unless the kill-switch happened to be on too. strict_route used to
	//     follow the kill-switch for that reason alone.
	//   - KillSwitch: everything else. Vair's own block, put up with the
	//     session (tunnelblock_windows.go); it needs leakProtect on.
	refreshRoutingLists("singbox")
	leakProtect := dnsLeakProtectionEnabled()
	useFakeIP := fakeIPEnabled()

	dns := buildDNSBlock(leakProtect, useFakeIP)

	// The interface takes an IPv6 address unless the user asked for v6 to go
	// around the tunnel. That address is what makes auto_route claim ::/0 — and
	// therefore what decides whether v6 can leave this machine outside the
	// tunnel at all. It is also what gives strict_route's filter something to
	// cover on the v6 side; without it the kill-switch was IPv4-only. A system
	// with IPv6 turned off takes no such address (tunTakesIPv6).
	tunAddrs := []string{tunAddress4}
	if tunTakesIPv6() {
		tunAddrs = append(tunAddrs, ipv6TunAddress)
	}
	tun := map[string]interface{}{
		"type":           "tun",
		"tag":            "tun-in",
		"interface_name": ifaceName,
		"address":        tunAddrs,
		"mtu":            currentMTU(),
		"auto_route":     true,
		"strict_route":   leakProtect, // on Windows: DNS filters only — leak protection's; the kill-switch is tunnelblock_windows.go
		"stack":          tunStack(),
	}

	proxyOut := map[string]interface{}{
		"type":        "socks",
		"tag":         "proxy",
		"server":      "127.0.0.1",
		"server_port": xraySocksPort,
		"username":    proxyAuthUser,
		"password":    proxyAuthPass,
	}

	// Routing rules are shared with the pure-sing-box path; build them via
	// the common helper. They carry the carve-out for Vair's own engines — the
	// xray child dialling the real server here, and whichever engine a running
	// test has started for the configuration it is measuring.
	rules := singboxRoutingRulesFor(true, true)

	// Exclude the real VPN server IP from the tunnel. In hybrid mode sing-box
	// can't auto-exclude it (its outbound is a local SOCKS to 127.0.0.1 — the
	// real server is hidden inside the xray child), so without this the xray
	// child's own connection to the server can be re-captured by the TUN and
	// looped back through the proxy. That loop manifests as an endless storm
	// of "creating connection to <server>" lines and 100% CPU even while idle.
	// The engine carve-out above is meant to prevent it, but process matching
	// on Windows is unreliable — with the gvisor stack the engine asks who owns
	// a connection before the connection exists, which is an upstream bug we
	// cannot fix from here. Pinning the server IP to direct is the backstop that
	// always holds. Prepended so it wins over `final: proxy`.
	if ip := net.ParseIP(serverIP); ip != nil {
		bits := "/32"
		if ip.To4() == nil {
			bits = "/128"
		}
		rules = append([]interface{}{
			map[string]interface{}{"ip_cidr": []string{serverIP + bits}, "outbound": "direct"},
		}, rules...)
	}

	// Block QUIC (UDP/443) when the node uses an XTLS flow (xtls-rprx-vision).
	// XTLS-Vision rejects UDP/443 ("XTLS rejected UDP/443 traffic"), so in TUN
	// mode a browser's HTTP/3 (QUIC) requests die and the site fails to load —
	// even though it works in proxy mode (where the browser only speaks TCP to
	// the HTTP proxy). Rejecting UDP/443 makes the browser fall back to TCP /
	// HTTP-2, which the tunnel handles fine. Appended after the bypass rules so
	// direct-routed QUIC (e.g. RU sites) is unaffected; only proxy-bound QUIC is
	// rejected.
	if blockQUIC {
		rules = append(rules, map[string]interface{}{
			"network": "udp", "port": 443, "action": "reject",
		})
	}

	// default_domain_resolver resolves the names sing-box dials itself on the
	// direct outbound: a program on "Apps without VPN" under FakeIP (its
	// lookup got a placeholder, and the engine connects by name), a direct
	// request through the LAN-shared proxy. Those leave around the tunnel, so
	// they are asked of Direct DNS — the resolver the user chose for exactly
	// that. It used to be the bootstrap server: those names went in plain UDP
	// to Quad9 instead of the chosen one, and the setting said it resolves the
	// VPN server's name and nothing else. Never through the proxy, so this
	// cannot loop. Without leak protection, the system resolver, as before.
	defaultResolver := "dns-local"
	if leakProtect {
		defaultResolver = "dns-direct"
	}
	route := map[string]interface{}{
		"auto_detect_interface":   true,
		"default_domain_resolver": domainResolverBlock(defaultResolver),
		// No find_process: it is not what makes the carve-out below work. A rule
		// that names a process asks for the lookup itself; this option asks for
		// it on every connection whether a rule needs the answer or not, and its
		// only other use is putting a program name in the log. Upstream leaves
		// it off for the same reason.
		//
		// How much this actually saves, measured on a live tunnel rather than
		// assumed: 186 process lookups in 20 seconds with it off. The carve-out
		// rule asks for nearly all of them by itself. What is saved is the
		// traffic that never reaches that rule — hijacked DNS, and the packets
		// refused at the tunnel's own addresses — so this is a smaller win than
		// it looks, and worth having only because it costs nothing.
		"rules": rules,
	}
	applySingboxRouteMode(route)
	reconcileDNSRuleSets(route, dns)

	cfg := map[string]interface{}{
		// The level follows the settings, like every other generated sing-box
		// config. It was pinned to "warn" here, which is the level at which the
		// engine says nothing about individual connections — so in the hybrid
		// path (VLESS/VMess/Trojan/Shadowsocks, i.e. most configs) the
		// connections panel had nothing to read and the rule counters nothing to
		// count, however the two settings that are supposed to turn them on were
		// set.
		"log":      map[string]interface{}{"level": singboxLogLevel(), "timestamp": true},
		"dns":      dns,
		"inbounds": append([]interface{}{tun}, lanProxyInbounds()...),
		"outbounds": []interface{}{
			proxyOut,
			map[string]interface{}{"type": "direct", "tag": "direct"},
		},
		"route": route,
	}
	// Last: the platform gets to rewrite what it must (no-op on Windows; on
	// Linux the interface name, the stack, auto_redirect and the rule-set paths
	// the privileged helper will accept). Doing it here rather than threading
	// conditionals through the builder keeps one shape to read.
	adaptTUNConfig(cfg)
	return cfg
}

// buildDNSBlock returns the sing-box "dns" configuration block.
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
func buildDNSBlock(leakProtect, useFakeIP bool) map[string]interface{} {
	// only_blocked has the INVERSE policy: resolve everything directly by default,
	// and only blocked-in-RU domains through the tunnel (so they get a clean,
	// un-poisoned IP). Independent of the leak-protection toggle.
	// The modes whose traffic goes direct unless a list says otherwise resolve
	// that way too: the provider-side resolver by default, the tunnel only for
	// the names on the lists. Resolving everything through the tunnel — what the
	// China and selected-sites modes did — gave sites that are then reached
	// directly the addresses a resolver abroad hands out.
	switch routingMode() {
	case "only_blocked":
		return buildDNSBlockDirectDefault(nil, []string{"geosite-ru-blocked"})
	case "only_blocked_cn":
		return buildDNSBlockDirectDefault(gfwDomains(), nil)
	case "only_selected":
		return buildDNSBlockDirectDefault(nil, nil)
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
			directDNSServer(),
		}
		m := map[string]interface{}{
			"servers":  servers,
			"rules":    dnsDirectRules(&servers, "dns-local"),
			"final":    "dns-local",
			"strategy": dnsAddressStrategy(),
		}
		m["servers"] = servers
		withIndependentCache(m)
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
		directDNSServer(),
		// Remote: DoH through the proxy outbound. Always present
		// (acts as `final`) regardless of FakeIP setting.
		parseRemoteDNSServer(),
	}

	if useFakeIP {
		fake := map[string]interface{}{
			"tag":         "dns-fakeip",
			"type":        "fakeip",
			"inet4_range": "198.18.0.0/15",
		}
		// A v6 pool only when the tunnel carries v6: a fake address nothing
		// routes is an address nothing can connect to.
		if ipv6Mode() == ipv6Tunnel {
			fake["inet6_range"] = ipv6FakeRange
		}
		servers = append(servers, fake)
	}

	// 1. Static hosts, 2. the names that go direct — the same in both
	// branches, see dnsDirectRules.
	rules := dnsDirectRules(&servers, "dns-remote")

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
		"strategy": dnsAddressStrategy(),
	}
	withIndependentCache(m)
	return m
}

// dnsDirectRules is what Vair answers itself whether or not leak protection is
// on: the static hosts (a server of their own, added to servers), and the names
// that go around the tunnel anyway — the countries a bypass mode leaves direct
// and the without-VPN list — through Direct DNS. Neither is a leak: the first
// never leaves the machine, the second is traffic that does not use the tunnel.
//
// In the order routing applies the same lists (singboxRoutingRules): without
// VPN, then through VPN, then the countries. A site on both user lists goes
// direct, so its name does too; a through-VPN site in a bypassed country's zone
// goes through the tunnel, so its name goes to tunnelled — the server the
// module answers the tunnelled names with — instead of Direct DNS, which would
// hand it to the provider.
func dnsDirectRules(servers *[]interface{}, tunnelled string) []interface{} {
	rules := []interface{}{}

	// 1. Static hosts: hard-coded answers, checked before everything via
	// sing-box's "hosts" DNS server type. One server with a predefined
	// map is more efficient than one server per host.
	if hosts := staticHostsSnapshot(); len(hosts) > 0 {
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
	// takes it through the tunnel ahead of every list below (autoProbeHost).
	if r := probeDNSRule(tunnelled); r != nil {
		rules = append(rules, r)
	}

	// The through-VPN list goes ahead of the lists below when the rule order
	// checks it first (rule_order.go): its sites go through the tunnel, so
	// their names must not be looked up outside it. Resolved as the bypass modes
	// resolve that list further down.
	order := currentRuleOrder()
	proxyListDNS := func() []interface{} {
		return dnsListRules(effectiveProxyDomains(), tunnelled)
	}
	proxyFirst := ruleListBefore(order, ruleOrderProxy, ruleOrderDirect)
	if proxyFirst {
		rules = append(rules, proxyListDNS()...)
	}

	// 2. The without-VPN list.
	rules = append(rules, dnsListRules(effectiveDirectDomains(), "dns-direct")...)

	// Or only ahead of the DPI sites, which keep their place after the block
	// list.
	if !proxyFirst && ruleListBefore(order, ruleOrderProxy, ruleOrderBlock) {
		rules = append(rules, proxyListDNS()...)
	}

	// 2a. The DPI-bypass list resolves outside the tunnel too: these names go
	// around it (singboxRoutingRulesFor), so a
	// FakeIP answer would route them into it, and an answer from the far side of
	// the VPN would point them at a server near the VPN instead of near the
	// user. Over DoH to a public resolver, straight from this machine
	// (dpiDNSServer), unless the user chose Direct DNS: a plain answer for a
	// blocked site is what a provider forges.
	if domains := effectiveDPIDomains(); len(domains) > 0 {
		server := "dns-direct"
		if s := dpiDNSServer(); s != nil {
			*servers = append(*servers, s)
			server = "dns-dpi"
		}
		rules = append(rules, dnsListRules(domains, server)...)
	}

	// 3. The countries a bypass mode leaves direct — the country's zone and its
	// site list, matched the way routing matches them — so a site reached
	// directly is looked up by a resolver where the user is. The through-VPN
	// list goes first, as it does in the route.
	if routingMode() == "bypass_countries" {
		if ccs := bypassCountries(); len(ccs) > 0 {
			// The through-VPN names come before the countries, as in the route,
			// to the tunnelled resolver.
			rules = append(rules, dnsListRules(effectiveProxyDomains(), tunnelled)...)
			rules = append(rules, dnsListRules(customBlocklistDomains(), tunnelled)...)
			rules = append(rules, map[string]interface{}{"domain_suffix": ccs, "server": "dns-direct"})
			var sets []string
			for _, cc := range ccs {
				if fileExists(ruRuleSetLocalPath("geosite-" + cc + ".srs")) {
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
// and singboxRules): a plain entry by suffix, full: exactly, regexp: by the
// expression. The raw entries used to go in as suffixes, so "full:" and
// "regexp:" entries matched nothing and their names were resolved by whatever
// came next. IP entries are left out — a query has no address to match — and
// so are geosite: categories, which the route leaves out too.
func dnsListRules(entries []string, server string) []interface{} {
	b := classifyRules(entries).withoutConditions() // a query has a name, not a port
	b.sIPs = nil
	rules := singboxRules(b, "", false)
	for _, r := range rules {
		m := r.(map[string]interface{})
		delete(m, "outbound")
		m["server"] = server
	}
	return rules
}

// withIndependentCache adds the per-server DNS cache key to a DNS block, on the
// engines that need to be told. See dnsIndependentCache for which those are and
// why it is not simply always written.
func withIndependentCache(m map[string]interface{}) {
	if dnsIndependentCache() {
		m["independent_cache"] = true
	}
}

// buildDNSBlockDirectDefault is the DNS module for the direct-by-default modes
// (only_blocked, only_blocked_cn, only_selected). The names the mode tunnels —
// the user's "through VPN" lists plus tunnelled and the tunnelledSets rule sets
// (e.g. the blocked-in-RU list) — resolve through the proxy (dns-remote) so they
// get a clean, un-poisoned IP; everything else resolves directly (dns-direct,
// the final). No global FakeIP: the other names must resolve to their real
// direct IPs, and tunnelled traffic is still steered to the proxy by domain
// (sniff + the same lists, attached to the route by applySingboxRouteMode).
func buildDNSBlockDirectDefault(tunnelled, tunnelledSets []string) map[string]interface{} {
	servers := []interface{}{
		map[string]interface{}{"tag": "dns-local", "type": "local"},
		directDNSServer(),
		parseRemoteDNSServer(), // dns-remote (DoH through the proxy outbound)
	}
	// The tunnelled names resolve through the tunnel (dns-remote: a real IP
	// reached over the proxy). Everything else resolves direct (the final).
	tunServer := "dns-remote"
	rules := []interface{}{}
	// Static hosts win first.
	if hosts := staticHostsSnapshot(); len(hosts) > 0 {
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
	// the direct lists and the DPI sites (autoProbeHost).
	if r := probeDNSRule(tunServer); r != nil {
		rules = append(rules, r)
	}
	// Unless the rule order checks the through-VPN list first (rule_order.go):
	// then its names go ahead, through the tunnel, as its sites do.
	order := currentRuleOrder()
	proxyFirst := ruleListBefore(order, ruleOrderProxy, ruleOrderDirect)
	if proxyFirst {
		rules = append(rules, dnsListRules(effectiveProxyDomains(), tunServer)...)
	}
	// The without-VPN list wins over every list below, as it does in the
	// route: a site on it and on the blocked list is reached directly, so its
	// name is looked up directly too, not abroad through the tunnel.
	rules = append(rules, dnsListRules(effectiveDirectDomains(), "dns-direct")...)
	// Or ahead of the DPI sites only, which keep their place after the block
	// list.
	if !proxyFirst && ruleListBefore(order, ruleOrderProxy, ruleOrderBlock) {
		rules = append(rules, dnsListRules(effectiveProxyDomains(), tunServer)...)
	}
	// The DPI-bypass sites likewise, and ahead of the tunnelled lists for the
	// same reason: a site on both — a blocked one the bypass was aimed at — is the
	// bypass's while it runs. It leaves directly, so its name is looked up
	// directly. Over DoH, as in the other modes (dpiDNSServer): these modes
	// used to send them to Direct DNS in plain, which «DNS for these sites» said
	// they did not — seen from outside the VM, discord.com asked of 77.88.8.8
	// over UDP.
	if domains := effectiveDPIDomains(); len(domains) > 0 {
		server := "dns-direct"
		if s := dpiDNSServer(); s != nil {
			servers = append(servers, s)
			server = "dns-dpi"
		}
		rules = append(rules, dnsListRules(domains, server)...)
	}
	// What the mode sends through the tunnel is resolved through it too: the
	// manual and URL "through VPN" lists, the mode's own list, and the check-IP
	// service, which every one of these modes routes through the tunnel.
	rules = append(rules, dnsListRules(effectiveProxyDomains(), tunServer)...)
	rules = append(rules, dnsListRules(customBlocklistDomains(), tunServer)...)
	proxyDomains := append([]string(nil), tunnelled...)
	if h := checkIPHost(); h != "" {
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
		"strategy": dnsAddressStrategy(),
	}
	withIndependentCache(m)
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
func reconcileDNSRuleSets(route, dns map[string]interface{}) {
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
		path := ruRuleSetLocalPath(tag + ".srs")
		if !fileExists(path) {
			vlog("warning", "dns: rule set %s is not on this machine — its DNS rule is left out", tag)
			continue
		}
		sets = append(sets, map[string]interface{}{
			"type": "local", "tag": tag, "format": "binary", "path": path,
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
// even when FakeIP is on. See the rule that uses it in buildDNSBlock.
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

// bootstrapDNSIP returns just the IP component of the bootstrap DNS
// setting. If the user wrote a full URL like "https://9.9.9.9/...",
// strip it back to the host so sing-box's "udp" server type can use
// it directly.
func bootstrapDNSIP() string {
	return plainDNSAddress("bootstrap", currentBootstrapDNS(), defaultBootstrapDNS)
}
func directDNSIP() string { return plainDNSAddress("direct", currentDirectDNS(), defaultDirectDNS) }

// directDNSSystem is the Direct DNS value that means "the system resolver" —
// the provider's or the router's, whatever this machine is set to use. The one
// choice that resolves names only the local network knows (printer.lan, a
// company's internal domains) and that gives a CDN's answer for where the user
// actually is; a public resolver can do neither.
const directDNSSystem = "system"

// directDNSServer is the dns-direct server: plain UDP to the address set, or
// the system resolver when that is what was chosen.
func directDNSServer() map[string]interface{} {
	if strings.EqualFold(currentDirectDNS(), directDNSSystem) {
		return map[string]interface{}{"tag": "dns-direct", "type": "local"}
	}
	return map[string]interface{}{"tag": "dns-direct", "type": "udp", "server": directDNSIP()}
}

// dpiDNSServer is the resolver for the DPI-bypass sites' names: DoH to
// a public resolver by address — no name to resolve first, and the certificate
// of each covers the address — with no detour, so the query leaves directly,
// like the sites themselves. Nil when the user chose Direct DNS instead.
func dpiDNSServer() map[string]interface{} {
	addr, port, path, ok := dpiDoHEndpoint()
	if !ok {
		return nil
	}
	s := map[string]interface{}{"tag": "dns-dpi", "type": "https", "server": addr}
	if port != 0 {
		s["server_port"] = port
	}
	if path != "/dns-query" {
		s["path"] = path
	}
	return s
}

// The DoH resolvers offered for the bypass sites' names, by the value stored in
// DPIDNS. Each answers DoH at its own address. Quad9 is the default: Cloudflare,
// the default before, is slowed down in Russia at times (the bootstrap default
// left it for the same reason), and a name that cannot be looked up is a site
// that does not open.
var dpiDoHPresets = map[string]string{
	"":           "9.9.9.9",
	"quad9":      "9.9.9.9",
	"cloudflare": "1.1.1.1",
	"google":     "8.8.8.8",
	"adguard":    "94.140.14.14",
}

// dpiDoHEndpoint is where the bypass sites' names are asked: a resolver's
// address, its port (0 for 443) and the path of its DoH endpoint; ok is false
// for Direct DNS. An own value is an address ("9.9.9.9", "[2620:fe::fe]") or an
// https URL whose host is an address; anything else — a name would need a
// resolver of its own first — falls back to the default, and the log says so.
func dpiDoHEndpoint() (addr string, port int, path string, ok bool) {
	v := currentDPIDNS()
	if v == "direct" {
		return "", 0, "", false
	}
	if ip, ok := dpiDoHPresets[v]; ok {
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
	vlog("warning", "DNS for the DPI-bypass sites: %q is not an address or an https URL with an address — using Quad9", v)
	return dpiDoHPresets[""], 0, "/dns-query", true
}

// plainDNSAddress is the address a plain-UDP DNS slot can use: an IP address,
// taken out of a URL if one was written. A name is not usable there — resolving
// it would need a resolver of its own, and sing-box refuses to start on it — so
// a value that is not an address falls back to the default, and the log says
// which setting was ignored, rather than the tunnel failing to come up.
func plainDNSAddress(slot, v, def string) string {
	host := stripURLToHost(v)
	if host == "" {
		return def
	}
	if net.ParseIP(host) == nil {
		vlog("warning", "DNS: the %s server %q is not an IP address — using %s", slot, v, def)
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

// parseRemoteDNSServer constructs the sing-box server-config map for
// the remote DNS slot. Accepts plain IP, IP with scheme, or full DoH
// URL — sing-box server types are picked accordingly.
func parseRemoteDNSServer() map[string]interface{} {
	v := strings.TrimSpace(currentRemoteDNS())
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

// ─────────────────────────── helpers ─────────────────────────────

func findFreePort() (int, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return 0, err
	}
	port := ln.Addr().(*net.TCPAddr).Port
	ln.Close()
	return port, nil
}

func portFree(port int) bool {
	ln, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", port))
	if err != nil {
		return false
	}
	ln.Close()
	return true
}

func waitForPort(port int, deadline time.Time) bool {
	addr := fmt.Sprintf("127.0.0.1:%d", port)
	for time.Now().Before(deadline) {
		if c, err := net.DialTimeout("tcp", addr, 200*time.Millisecond); err == nil {
			c.Close()
			return true
		}
		time.Sleep(80 * time.Millisecond)
	}
	return false
}

// makeSharedTransport builds an http.Transport that proxies through the local
// HTTP proxy on httpPort. When user != "" it embeds Basic-auth credentials in
// the proxy URL — needed for the live-connection health probe once the user
// enables HTTP-proxy auth (the throwaway test proxies pass "" here, so no auth).
func makeSharedTransport(httpPort int, user, pass string) *http.Transport {
	proxyURL, _ := url.Parse(fmt.Sprintf("http://127.0.0.1:%d", httpPort))
	if user != "" {
		proxyURL.User = url.UserPassword(user, pass)
	}
	return &http.Transport{
		Proxy: http.ProxyURL(proxyURL), DisableKeepAlives: false, ForceAttemptHTTP2: false,
		// Track the warm-up budget: the priming request's TLS/Reality handshake
		// goes through this transport, so a tight handshake timeout would defeat
		// a raised warm-up setting for "slow to connect" servers.
		MaxIdleConnsPerHost: 4, TLSHandshakeTimeout: currentWarmupTimeout(),
		DialContext: (&net.Dialer{Timeout: dialTimeout, KeepAlive: 30 * time.Second}).DialContext,
	}
}

// autoProbeURL is the built-in tunnel check address (Settings → Connection,
// "Tunnel check address", picks another — tunnelCheckURL): a tiny 204 with no
// body, on a foreign host. HTTPS is used deliberately: the plain-HTTP
// connectivitycheck host routes/throttles unpredictably (observed 300–800ms),
// while www.gstatic.com over TLS tracks the real path latency (~100–200ms) and
// reuses the kept-alive connection so the handshake cost is paid only once. It
// is not the PING address (Settings → Testing): that one measures
// configurations through test engines, this one the live connection.
// A var, not a const, only so a test can point it at a local server: nothing in
// the program writes it.
var autoProbeURL = "https://www.gstatic.com/generate_204"

// tunnelCheckURL is the address the live connection is checked with: the
// setting, or autoProbeURL. A running connection keeps the one it was started
// with (sessionFacts.CheckURL): its routes were written for that one.
func tunnelCheckURL() string {
	settingsMu.RLock()
	u := appSettings.TunnelCheckURL
	settingsMu.RUnlock()
	return checkURLOr(u)
}

// checkURLOr is the stored setting as the check uses it. Callers that already
// hold the settings lock pass the field themselves.
func checkURLOr(stored string) string {
	if u := strings.TrimSpace(stored); u != "" && validTestURL(u) {
		return u
	}
	return autoProbeURL
}

// probeTarget is what the routing and the DNS take through the tunnel for the
// check (tunnelCheckURL): its host name, or its address when it is one. Ahead
// of the user's lists and of everything that would send it around: the
// DPI-bypass sites, the without-VPN list, a bypass mode's direct default. Ahead
// of the block list too: a check that is blocked fails every server.
//
// "Not on any direct list" used to be all that kept the check in the tunnel, and
// the DPI lists broke that: www.gstatic.com is on the YouTube list, YouTube is
// on by default, and since 3.0.0 the bypass sites go around a full tunnel too.
// The check then measured the direct path — a dead server passed it, and where
// that path failed (a strategy that breaks the site, a DoH resolver the provider
// blocks) every server failed it, and AUTO went through the whole list. Neither
// for a loopback address, which never leaves the machine (a test's local
// server).
func probeTarget() (host string, ip netip.Addr) {
	u, err := url.Parse(tunnelCheckURL())
	if err != nil {
		return "", netip.Addr{}
	}
	h := strings.ToLower(u.Hostname())
	if a, err := netip.ParseAddr(h); err == nil {
		a = a.Unmap()
		if a.IsLoopback() || a.IsUnspecified() {
			return "", netip.Addr{}
		}
		return "", a
	}
	return h, netip.Addr{}
}

// autoProbeHost is probeTarget's name, "" for an address.
func autoProbeHost() string {
	h, _ := probeTarget()
	return h
}

// probeRouteRule is the sing-box route rule that keeps the tunnel check on the
// VPN (probeTarget), and probeDNSRule its name's lookup, through the tunnel's
// resolver; probeXrayRule is the same for xray. The exact name only: the rest
// of its domain stays wherever the lists put it. nil with nothing to route.
func probeRouteRule() map[string]interface{} {
	h, ip := probeTarget()
	switch {
	case h != "":
		return map[string]interface{}{"domain": []string{h}, "outbound": "proxy"}
	case ip.IsValid():
		return map[string]interface{}{"ip_cidr": []string{netip.PrefixFrom(ip, ip.BitLen()).String()}, "outbound": "proxy"}
	}
	return nil
}

func probeDNSRule(server string) map[string]interface{} {
	h := autoProbeHost()
	if h == "" || server == "" {
		return nil
	}
	return map[string]interface{}{"domain": []string{h}, "server": server}
}

func probeXrayRule() map[string]interface{} {
	h, ip := probeTarget()
	switch {
	case h != "":
		return map[string]interface{}{"type": "field", "domain": []string{"full:" + h}, "outboundTag": "proxy"}
	case ip.IsValid():
		return map[string]interface{}{"type": "field", "ip": []string{ip.String()}, "outboundTag": "proxy"}
	}
	return nil
}

func probeLiveTunnel(cm *connManager) (bool, time.Duration) {
	ok, rtt, _ := probeLiveTunnelWhy(cm)
	return ok, rtt
}

// liveCheckURL is the address the live connection is checked against: the one
// it was started with. Its routes take that one through the tunnel, and a
// changed setting waits for the next connection.
func liveCheckURL(cm *connManager) string {
	u := tunnelCheckURL()
	cm.mu.Lock()
	if f := cm.startedWith; f != nil && f.CheckURL != "" {
		u = f.CheckURL
	}
	cm.mu.Unlock()
	return u
}

// probeLiveTunnelWhy is probeLiveTunnel with the reason a failed check failed:
// how far its last request got (probeTrace.why). Empty when it passed.
func probeLiveTunnelWhy(cm *connManager) (bool, time.Duration, string) {
	cs := cm.snap()
	if cs.Status != ConnConnected {
		return true, 0, ""
	}
	var tr *http.Transport
	if cs.Mode == ModeProxy {
		if cs.HTTPPort <= 0 {
			return true, 0, ""
		}
		// The live proxy carries the user's HTTP-auth credentials (when enabled),
		// so the probe must authenticate to its own proxy or it 407s and the
		// candidate looks dead.
		hu, hp := proxyHttpCreds()
		tr = makeSharedTransport(cs.HTTPPort, hu, hp) // keep-alive ON
	} else {
		// TUN: all system traffic routes through the tunnel, so a direct
		// request measures the live connection. Keep-alive ON so the warm-up
		// request below amortises the TLS handshake before we measure.
		tr = &http.Transport{
			Proxy:               nil,
			DisableKeepAlives:   false,
			ForceAttemptHTTP2:   true,
			MaxIdleConns:        2,
			TLSHandshakeTimeout: warmupTimeout,
			DialContext:         (&net.Dialer{Timeout: dialTimeout, KeepAlive: 30 * time.Second}).DialContext,
		}
	}
	defer tr.CloseIdleConnections()
	// 4s per attempt: long enough for a slow-but-alive hop, short enough that a
	// dead config (warm-up + retry) is caught well inside a 15s health interval.
	client := &http.Client{
		Transport:     tr,
		Timeout:       4 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	probeURL := liveCheckURL(cm)
	// Why the last failed request failed. Only the check that ends a session
	// says it out loud; the rest of the callers drop it.
	why := ""
	// One small helper: GET the probe URL, drain+close, return (statusOK, rtt, err).
	do := func() (bool, time.Duration, error) {
		req, err := http.NewRequest("GET", probeURL, nil)
		if err != nil {
			why = shortErr(err.Error())
			return false, 0, err
		}
		pt := &probeTrace{viaProxy: cs.Mode == ModeProxy}
		req = req.WithContext(httptrace.WithClientTrace(req.Context(), pt.clientTrace()))
		start := time.Now()
		resp, err := client.Do(req)
		if err != nil {
			why = pt.why(err, client.Timeout)
			return false, 0, err
		}
		rtt := time.Since(start)
		io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		resp.Body.Close()
		if resp.StatusCode >= 500 {
			why = fmt.Sprintf("the check address answered HTTP %d", resp.StatusCode)
		}
		return resp.StatusCode < 500, rtt, nil
	}
	// Warm-up: establishes the (TLS) connection so the measured request reuses it
	// via keep-alive — the measured rtt then reflects the network round-trip, not
	// the handshake, matching what the manual ping reports. If the warm-up fails,
	// retry once: two cold failures in a row mean the link genuinely can't pass
	// traffic, so we don't waste a third attempt on the measurement.
	if _, _, err := do(); err != nil {
		if _, _, err2 := do(); err2 != nil {
			return false, 0, why
		}
	}
	// Measured request over the now-warm connection, with one retry so a single
	// transient blip (TCP reset, momentary loss) isn't counted as a failure.
	ok, rtt, err := do()
	if err != nil {
		if ok2, rtt2, err2 := do(); err2 == nil {
			if ok2 {
				why = ""
			}
			return ok2, rtt2, why
		}
		return false, 0, why
	}
	if ok {
		why = ""
	}
	return ok, rtt, why
}

// probeTrace follows one check request through its steps, so that a failure
// can say where it stopped. "No traffic" covered four different faults: a name
// that never resolves (a DNS client or a DNS filter that holds the query), a
// connection that never completes (something that drops it before it reaches
// the tunnel), a TLS handshake nobody answers, and a server that answers with
// an error. Each has a different culprit, and the log could not tell them
// apart.
//
// The callbacks run on the transport's goroutines — the dial is one of its
// own, and several connection attempts can overlap — hence the lock.
type probeTrace struct {
	// viaProxy: the request goes to a local proxy, so the connection the trace
	// sees is the one to that proxy, not to the check address.
	viaProxy bool

	mu                 sync.Mutex
	host               string
	dnsStart, dnsDone  time.Time
	dnsAddr            string
	dnsErr             error
	connAddr           string
	connStart, connEnd time.Time
	connErr            error
	tlsStart, tlsEnd   time.Time
	tlsErr             error
	reused             bool
	wrote              bool
}

func (p *probeTrace) clientTrace() *httptrace.ClientTrace {
	at := func(f func(now time.Time)) {
		now := time.Now()
		p.mu.Lock()
		f(now)
		p.mu.Unlock()
	}
	return &httptrace.ClientTrace{
		DNSStart: func(i httptrace.DNSStartInfo) {
			at(func(now time.Time) { p.host, p.dnsStart = i.Host, now })
		},
		DNSDone: func(i httptrace.DNSDoneInfo) {
			at(func(now time.Time) {
				p.dnsDone, p.dnsErr = now, i.Err
				if len(i.Addrs) > 0 {
					p.dnsAddr = i.Addrs[0].String()
				}
			})
		},
		ConnectStart: func(_, addr string) {
			at(func(now time.Time) {
				if p.connStart.IsZero() {
					p.connStart = now
				}
				p.connAddr = addr
			})
		},
		ConnectDone: func(_, addr string, err error) {
			at(func(now time.Time) { p.connAddr, p.connEnd, p.connErr = addr, now, err })
		},
		TLSHandshakeStart: func() { at(func(now time.Time) { p.tlsStart = now }) },
		TLSHandshakeDone: func(_ tls.ConnectionState, err error) {
			at(func(now time.Time) { p.tlsEnd, p.tlsErr = now, err })
		},
		GotConn: func(i httptrace.GotConnInfo) {
			at(func(time.Time) { p.reused = i.Reused })
		},
		WroteRequest: func(i httptrace.WroteRequestInfo) {
			at(func(time.Time) { p.wrote = i.Err == nil })
		},
	}
}

// why says how far the request got before err, in one line for the log:
//
//	www.gstatic.com → 142.250.74.3 (0.0 s); connecting to 142.250.74.3:443: no answer within 4 s
//
// The address is the check host's, not anything of the user's.
func (p *probeTrace) why(err error, limit time.Duration) string {
	p.mu.Lock()
	defer p.mu.Unlock()
	timedOut := false
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		timedOut = true
	}
	noAnswer := "no answer"
	if timedOut {
		noAnswer = "no answer within " + strconv.FormatFloat(limit.Seconds(), 'f', -1, 64) + " s"
	}
	took := func(a, b time.Time) string { return fmt.Sprintf("%.1f s", b.Sub(a).Seconds()) }
	failed := func(e error) string { return "failed: " + shortErr(e.Error()) }
	var steps []string
	say := func(last string) string { return strings.Join(append(steps, last), "; ") }

	if !p.dnsStart.IsZero() {
		switch {
		case p.dnsDone.IsZero():
			return say("looking up " + p.host + ": " + noAnswer)
		case p.dnsErr != nil:
			return say("looking up " + p.host + " " + failed(p.dnsErr))
		default:
			steps = append(steps, fmt.Sprintf("%s → %s (%s)", p.host, p.dnsAddr, took(p.dnsStart, p.dnsDone)))
		}
	}
	where := p.connAddr
	if p.viaProxy {
		where = "the local proxy " + where
	}
	switch {
	case p.reused:
		steps = append(steps, "the open connection")
	case !p.connStart.IsZero() && p.connEnd.IsZero():
		return say("connecting to " + where + ": " + noAnswer)
	case p.connErr != nil:
		return say("connecting to " + where + " " + failed(p.connErr))
	case !p.connEnd.IsZero():
		steps = append(steps, fmt.Sprintf("connected to %s (%s)", where, took(p.connStart, p.connEnd)))
	}
	switch {
	case !p.tlsStart.IsZero() && p.tlsEnd.IsZero():
		return say("TLS handshake: " + noAnswer)
	case p.tlsErr != nil:
		return say("TLS handshake " + failed(p.tlsErr))
	case !p.tlsEnd.IsZero():
		steps = append(steps, fmt.Sprintf("TLS (%s)", took(p.tlsStart, p.tlsEnd)))
	}
	if p.wrote {
		if timedOut {
			return say("request sent: " + noAnswer)
		}
		return say("request sent: " + shortErr(err.Error()))
	}
	return say(shortErr(err.Error()))
}

// succeeded is the steps of a request that got its answer, ending in last.
func (p *probeTrace) succeeded(last string) string {
	p.mu.Lock()
	defer p.mu.Unlock()
	took := func(a, b time.Time) string { return fmt.Sprintf("%.2f s", b.Sub(a).Seconds()) }
	var steps []string
	if !p.dnsStart.IsZero() && !p.dnsDone.IsZero() {
		steps = append(steps, fmt.Sprintf("%s → %s (%s)", p.host, p.dnsAddr, took(p.dnsStart, p.dnsDone)))
	}
	where := p.connAddr
	if p.viaProxy {
		where = "the local proxy " + where
	}
	switch {
	case p.reused:
		steps = append(steps, "the open connection")
	case !p.connEnd.IsZero():
		steps = append(steps, fmt.Sprintf("connected to %s (%s)", where, took(p.connStart, p.connEnd)))
	}
	if !p.tlsEnd.IsZero() {
		steps = append(steps, fmt.Sprintf("TLS (%s)", took(p.tlsStart, p.tlsEnd)))
	}
	return strings.Join(append(steps, last), "; ")
}

func shortErr(s string) string {
	if idx := strings.LastIndex(s, ": "); idx >= 0 && idx < len(s)-2 {
		if tail := s[idx+2:]; len(tail) < 90 {
			return tail
		}
	}
	if len(s) > 90 {
		return s[:90]
	}
	return s
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}

// writeTempJSON serialises a generated engine config to a private file and
// returns its path. It lands in volatileDirPath(), NOT the system temp dir:
// these files carry the proxy credentials, the Reality keys and the real server
// address, and on Linux os.CreateTemp("") means /tmp — a shared directory where
// the name is guessable by glob and the file outlives the session. 0600 is set
// explicitly rather than relying on the umask.
func writeTempJSON(data interface{}, prefix string) (string, error) {
	tmp, err := os.CreateTemp(volatileDirPath(), prefix+"-*.json")
	if err != nil {
		return "", err
	}
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		os.Remove(tmp.Name())
		return "", err
	}
	enc := json.NewEncoder(tmp)
	enc.SetIndent("", "  ")
	if err = enc.Encode(data); err != nil {
		tmp.Close()
		os.Remove(tmp.Name())
		return "", err
	}
	tmp.Close()
	return tmp.Name(), nil
}

// domainResolverBlock is what sing-box uses when it has to resolve a name for
// its own purposes — the outbound's server address above all.
//
// An object rather than a bare tag so it can carry a strategy of its own: the
// DNS block asks for A records only when v6 is blocked, and applying that here
// too would make a VPN server whose hostname has only an AAAA record
// unresolvable — the tunnel could not be built at all, on a setting that is
// about what goes THROUGH the tunnel. Whatever the user chose for their
// traffic, the server's own address is resolved either way, v4 first.
func domainResolverBlock(tag string) map[string]interface{} {
	return map[string]interface{}{"server": tag, "strategy": "prefer_ipv4"}
}

// ipv6ProbeURL answers only over IPv6 — it has no A record at all, so a request
// to it either goes out over v6 or fails to resolve. Cloudflare's, because it
// is the one such endpoint that is reliably up and returns nothing.
const ipv6ProbeURL = "https://ipv6.icanhazip.com"

// probeIPv6 asks whether IPv6 actually reaches the outside from here. Dialled
// with "tcp6" so it cannot quietly succeed over IPv4 and report the wrong
// answer. Used for a message, never to end a session.
func probeIPv6(cm *connManager) bool {
	cs := cm.snap()
	if cs.Status != ConnConnected {
		return false
	}
	d := &net.Dialer{Timeout: dialTimeout}
	tr := &http.Transport{
		Proxy: nil,
		DialContext: func(ctx context.Context, _, addr string) (net.Conn, error) {
			return d.DialContext(ctx, "tcp6", addr)
		},
		TLSHandshakeTimeout: warmupTimeout,
	}
	if cs.Mode == ModeProxy && cs.HTTPPort > 0 {
		// Through our own proxy: the engine decides the family at the exit, so
		// the dialler above would be answering about the wrong hop.
		hu, hp := proxyHttpCreds()
		tr = makeSharedTransport(cs.HTTPPort, hu, hp)
	}
	defer tr.CloseIdleConnections()
	client := &http.Client{Transport: tr, Timeout: 6 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	req, err := http.NewRequest("GET", ipv6ProbeURL, nil)
	if err != nil {
		return false
	}
	resp, err := client.Do(req)
	if err != nil {
		return false
	}
	io.Copy(io.Discard, io.LimitReader(resp.Body, 512)) //nolint:errcheck
	resp.Body.Close()
	return resp.StatusCode < 500
}
