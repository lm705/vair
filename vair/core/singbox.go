package core

import (
	"fmt"
	"net"
	"vair/internal/link"
)

// ─────────────────────────── sing-box config ────────────────────
//
// sing-box assembly mirrors the xray side: a small set of declarative
// builders here, stitched together by config dispatchers. The hybrid TUN
// path (xray-backed protocols tunnelled through sing-box) and the future
// pure-sing-box path (Hysteria2/TUIC) share the routing-rule builder so a
// settings change behaves identically no matter which engine is active.

// singboxChainEgress wires a multi-hop chain the way sing-box links hops:
// through "detour".
//
// Same order as everywhere else here — nodes[0] is the ENTRY your machine
// dials, nodes[last] is the EXIT whose address sites see. sing-box reads it the
// other way round from xray: an egress with "detour": X reaches its own server
// through X, so the EXIT carries the detour of the hop before it, and the ENTRY
// carries none.
//
// Returns the outbounds list and the endpoints list, because a WireGuard hop is
// an endpoint rather than an outbound — which is the whole point of doing this
// in sing-box. Nil, nil when a node has no sing-box egress.
func singboxChainEgress(nodes []*link.Node) ([]interface{}, []interface{}) {
	if len(nodes) < 2 {
		return nil, nil
	}
	last := len(nodes) - 1
	tagFor := func(i int) string {
		if i == last {
			return "proxy" // the routing rules already name this one
		}
		return fmt.Sprintf("hop%d", i)
	}

	var outs, eps []interface{}
	for i, n := range nodes {
		// A hop that already dials through a companion (ShadowTLS) has its
		// detour taken; it cannot also be dialled through the hop before it.
		if len(singboxCompanions(n)) > 0 {
			return nil, nil
		}
		out, ep := singboxOutboundForNode(n), singboxEndpointForNode(n)
		egress := out
		if egress == nil {
			egress = ep
		}
		if egress == nil {
			return nil, nil
		}
		egress["tag"] = tagFor(i)
		if i > 0 {
			egress["detour"] = tagFor(i - 1)
		}
		if out != nil {
			outs = append(outs, out)
		} else {
			eps = append(eps, ep)
		}
	}
	outs = append(outs, map[string]interface{}{"type": "direct", "tag": "direct"})
	return outs, eps
}

// buildSingboxChainProxyConfig is buildSingboxProxyConfig for a chain.
func buildSingboxChainProxyConfig(nodes []*link.Node, httpPort, socksPort int) map[string]interface{} {
	outs, eps := singboxChainEgress(nodes)
	if outs == nil {
		return nil
	}
	refreshRoutingLists("singbox")
	route := map[string]interface{}{
		"auto_detect_interface":   true,
		"default_domain_resolver": "dns-local",
		"rules":                   singboxRoutingRules(false),
	}
	applySingboxRouteMode(route)
	dns := buildDNSBlock(false, false)
	reconcileDNSRuleSets(route, dns)
	return map[string]interface{}{
		"log": map[string]interface{}{"level": singboxLogLevel(), "timestamp": true},
		"dns": dns,
		"inbounds": []interface{}{
			singboxProxyInbound("http", "http-in", httpPort, proxyHttpCreds),
			singboxProxyInbound("socks", "socks-in", socksPort, proxySocksCreds),
		},
		"outbounds": outs,
		"endpoints": eps,
		"route":     route,
	}
}

// buildSingboxChainTUNConfig is buildSingboxTUNConfig for a chain: the same TUN
// front-end, with the chain's egress in place of the single one.
func buildSingboxChainTUNConfig(nodes []*link.Node, ifaceName string) map[string]interface{} {
	if len(nodes) < 2 {
		return nil
	}
	cfg := buildSingboxTUNConfig(nodes[len(nodes)-1], ifaceName)
	if cfg == nil {
		return nil
	}
	outs, eps := singboxChainEgress(nodes)
	if outs == nil {
		return nil
	}
	cfg["outbounds"] = outs
	cfg["endpoints"] = eps
	return cfg
}

// singboxEgress is the outbounds list: the protocol's own outbound when it has
// one, and always a direct outbound for the traffic routing sends around the
// tunnel.
func singboxEgress(out map[string]interface{}) []interface{} {
	list := []interface{}{}
	if out != nil {
		list = append(list, out)
	}
	return append(list, map[string]interface{}{"type": "direct", "tag": "direct"})
}

// singboxEndpoints is the endpoints list, omitted entirely when the protocol
// does not use one.
//
// Nil rather than an empty slice on purpose: an "endpoints": [] in the document
// is a key the config validator in the privileged helper would have to accept
// for every configuration rather than only for the ones that need it.
func singboxEndpoints(ep map[string]interface{}) []interface{} {
	if ep == nil {
		return nil
	}
	return []interface{}{ep}
}

// buildSingboxTestConfig builds a minimal sing-box config for ping/speed
// probing: one HTTP inbound on httpPort, one proxy outbound for the node,
// plus a direct outbound, no routing. This is the sing-box analogue of the
// xray "test" config (buildXrayConfigForNode with socksPort = -1). Returns
// nil for protocols sing-box doesn't own — callers gate on engineFor.
func buildSingboxTestConfig(n *link.Node, httpPort int) map[string]interface{} {
	if n == nil {
		return nil
	}
	out, ep := singboxOutboundForNode(n), singboxEndpointForNode(n)
	if out == nil && ep == nil {
		return nil
	}
	return map[string]interface{}{
		"log": map[string]interface{}{"level": singboxLogLevel(), "timestamp": true},
		"inbounds": []interface{}{
			map[string]interface{}{
				"type":        "http",
				"tag":         "http-in",
				"listen":      "127.0.0.1",
				"listen_port": httpPort,
			},
		},
		"outbounds": append(singboxEgress(out), singboxCompanions(n)...),
		"endpoints": singboxEndpoints(ep),
	}
}

// buildSingboxProxyConfig builds the sing-box config for a persistent local
// proxy session (system-proxy mode) of a UDP-family node. HTTP + SOCKS
// inbounds on 127.0.0.1 (apps / system proxy point here, via the byte
// counter), the protocol outbound plus a direct outbound, and the shared
// routing rules (which keep Vair's own engines out of the tunnel, live or
// under test). A minimal legacy DNS block (the
// same one hybrid TUN uses with leak-protection off) plus a matching
// default_domain_resolver keeps sing-box 1.13 from rejecting the config for
// a missing resolver. Returns nil if sing-box can't build an outbound for n.
// singboxProxyInbound builds one user-facing sing-box proxy inbound (http or
// socks) on 127.0.0.1, adding Basic/username auth when creds() returns a
// non-empty user. Shared by the Hysteria2/TUIC proxy path so its auth matches
// the xray path and the LAN share.
func singboxProxyInbound(typ, tag string, port int, creds func() (string, string)) map[string]interface{} {
	in := map[string]interface{}{
		"type": typ, "tag": tag,
		"listen": "127.0.0.1", "listen_port": port,
	}
	if u, p := creds(); u != "" {
		in["users"] = singboxInboundUsers(u, p)
	}
	return in
}

func buildSingboxProxyConfig(n *link.Node, httpPort, socksPort int) map[string]interface{} {
	if n == nil {
		return nil
	}
	out, ep := singboxOutboundForNode(n), singboxEndpointForNode(n)
	if out == nil && ep == nil {
		return nil
	}
	refreshRoutingLists("singbox")

	route := map[string]interface{}{
		"auto_detect_interface":   true,
		"default_domain_resolver": "dns-local",
		"rules":                   singboxRoutingRules(false),
	}
	applySingboxRouteMode(route)
	dns := buildDNSBlock(false, false)
	reconcileDNSRuleSets(route, dns)

	return map[string]interface{}{
		"log": map[string]interface{}{"level": singboxLogLevel(), "timestamp": true},
		"dns": dns,
		"inbounds": []interface{}{
			singboxProxyInbound("http", "http-in", httpPort, proxyHttpCreds),
			singboxProxyInbound("socks", "socks-in", socksPort, proxySocksCreds),
		},
		"outbounds": append(singboxEgress(out), singboxCompanions(n)...),
		"endpoints": singboxEndpoints(ep),
		"route":     route,
	}
}

// buildSingboxTUNConfig builds the pure-sing-box TUN config for a UDP-family
// node (Hysteria2/TUIC). It is the single-process analogue of
// buildHybridTUNConfig: instead of a socks outbound dialling an xray child,
// the protocol outbound dials the VPN server directly. No xray carve-out in
// the routing rules (there is no xray process — sing-box's own outbound
// bypasses TUN via auto_detect_interface). DNS, the TUN inbound, leak
// protection and RU/direct bypass behave exactly as in hybrid TUN so the
// kill-switch / split-tunnel behaviour is identical regardless of protocol.
//
// Trade-off: there is no local SOCKS hop here, so the byte counter cannot be
// inserted — session/lifetime traffic stats are unavailable for Hysteria2/
// TUIC TUN sessions (surfaced in the UI). Returns nil if sing-box can't
// build an outbound for n.
func buildSingboxTUNConfig(n *link.Node, ifaceName string) map[string]interface{} {
	if n == nil {
		return nil
	}
	out, ep := singboxOutboundForNode(n), singboxEndpointForNode(n)
	if out == nil && ep == nil {
		return nil
	}
	refreshRoutingLists("singbox")
	leakProtect := dnsLeakProtectionEnabled()
	useFakeIP := fakeIPEnabled()

	tunAddrs := []string{tunAddress4}
	if tunTakesIPv6() { // see buildHybridTUNConfig
		tunAddrs = append(tunAddrs, ipv6TunAddress)
	}
	tun := map[string]interface{}{
		"type":           "tun",
		"tag":            "tun-in",
		"interface_name": ifaceName,
		"address":        tunAddrs,
		"mtu":            currentMTU(),
		"auto_route":     true,
		"strict_route":   leakProtect, // leak protection's DNS filter (see buildHybridTUNConfig)
		"stack":          tunStack(),
	}

	// See buildHybridTUNConfig: what the engine dials itself is resolved by
	// Direct DNS.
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
		"rules": singboxRoutingRules(true),
	}
	applySingboxRouteMode(route)
	dns := buildDNSBlock(leakProtect, useFakeIP)
	reconcileDNSRuleSets(route, dns)

	cfg := map[string]interface{}{
		"log":       map[string]interface{}{"level": singboxLogLevel(), "timestamp": true},
		"dns":       dns,
		"inbounds":  append([]interface{}{tun}, lanProxyInbounds()...),
		"outbounds": append(singboxEgress(out), singboxCompanions(n)...),
		"endpoints": singboxEndpoints(ep),
		"route":     route,
	}
	adaptTUNConfig(cfg) // see the hybrid builder
	return cfg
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
