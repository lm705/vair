package enginecfg

import (
	"fmt"
	"maps"
	"slices"

	"vair/internal/link"
)

// ─────────────────────────── sing-box config ────────────────────
//
// sing-box assembly mirrors the xray side: a small set of declarative
// builders here, stitched together by config dispatchers. Every tunnel shares
// the interface, the routing rules and the DNS, so a settings change behaves
// identically no matter which engine has the server.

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
func (o *Options) singboxChainEgress(nodes []*link.Node) (outs, eps []interface{}) {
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

	for i, n := range nodes {
		// A hop that already dials through a companion (ShadowTLS) has its
		// detour taken; it cannot also be dialled through the hop before it.
		if len(o.singboxCompanions(n)) > 0 {
			return nil, nil
		}
		out, ep := o.singboxOutbound(n), singboxEndpoint(n)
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

// singboxEgress is the outbounds and endpoints a configuration reaches its
// servers with: the protocol's own outbound when it has one, always a direct
// outbound for the traffic routing sends around the tunnel, and whatever the
// first one dials through (singboxCompanions). More than one node is a chain.
// Nil outbounds when sing-box does not carry a node.
//
// The endpoints are nil rather than an empty slice when the protocol does not
// use one, on purpose: an "endpoints": [] in the document is a key the config
// validator in the privileged helper would have to accept for every
// configuration rather than only for the ones that need it.
func (o *Options) singboxEgress(nodes []*link.Node) (outs, eps []interface{}) {
	if len(nodes) != 1 {
		return o.singboxChainEgress(nodes)
	}
	n := nodes[0]
	out, ep := o.singboxOutbound(n), singboxEndpoint(n)
	if out == nil && ep == nil {
		return nil, nil
	}
	if out != nil {
		outs = append(outs, out)
	}
	if ep != nil {
		eps = append(eps, ep)
	}
	outs = append(outs, map[string]interface{}{"type": "direct", "tag": "direct"})
	return append(outs, o.singboxCompanions(n)...), eps
}

func (o *Options) singboxLogBlock() map[string]interface{} {
	return map[string]interface{}{"level": o.SingboxLog, "timestamp": true}
}

// SingboxTest is the configuration a ping or a speed test runs a server with:
// one HTTP listener and everything to the server. Nil for a server sing-box has
// no outbound for (EngineForNode).
//
// The server is named as the way out. Without that sing-box takes the first
// outbound, and a WireGuard server is not one but an endpoint: its test went
// out directly, so that a server that is not there passed it.
func (o *Options) SingboxTest(n *link.Node, httpPort int) map[string]interface{} {
	outs, eps := o.singboxEgress([]*link.Node{n})
	if outs == nil {
		return nil
	}
	cfg := map[string]interface{}{
		"log":       o.singboxLogBlock(),
		"inbounds":  []interface{}{singboxInbound("http", "http-in", "127.0.0.1", httpPort, Login{})},
		"outbounds": outs,
		"endpoints": eps,
	}
	route := map[string]interface{}{"final": "proxy"}
	if ResolvesSites(n) {
		// A remote server set by its name would have to be looked up first, by
		// the system: the default one is an address.
		own := *o
		if d, ok := ParseDNSServer(o.RemoteDNS); !ok || !d.byAddress() {
			own.RemoteDNS = DefaultRemoteDNS
		}
		dns := map[string]interface{}{"strategy": "prefer_ipv4"}
		own.resolveThroughVPN(route, dns)
		askWithoutUDP(dns, []*link.Node{n})
		cfg["dns"] = dns
	}
	cfg["route"] = route
	return cfg
}

// singboxInbound builds an HTTP or SOCKS listener, with a login when there is
// one. The user-facing listeners of a proxy session and the ones shared with
// the local network are both made here, so their logins match the xray path's.
func singboxInbound(typ, tag, bind string, port int, login Login) map[string]interface{} {
	in := map[string]interface{}{
		"type": typ, "tag": tag,
		"listen": bind, "listen_port": port,
	}
	if login.User != "" {
		in["users"] = SingboxUsers(login)
	}
	return in
}

// SingboxUsers builds the sing-box inbound `users` list (Basic auth for http,
// username/password for socks) for a single credential pair.
func SingboxUsers(login Login) []interface{} {
	return []interface{}{
		map[string]interface{}{"username": login.User, "password": login.Pass},
	}
}

// SingboxProxy builds the configuration of a proxy session over one server or a
// chain: HTTP and SOCKS listeners on 127.0.0.1 (the programs and the system
// proxy point here, through the byte counter), the way to the servers, and the
// shared routing rules, which keep Vair's own engines out of the tunnel, live or
// under test. The DNS block is the one a tunnel has with leak protection off,
// for the names of what goes out directly: those are asked of the system, or
// under the proxy kill-switch of the resolvers xray asks then (xrayDNS). Nil
// when sing-box does not carry a node.
func (s *Session) SingboxProxy(nodes []*link.Node, httpPort, socksPort int) map[string]interface{} {
	outs, eps := s.singboxEgress(nodes)
	if outs == nil {
		return nil
	}
	resolver := "dns-local"
	if s.EngineResolves {
		resolver = "dns-direct"
	}
	route := map[string]interface{}{
		"auto_detect_interface":   true,
		"default_domain_resolver": resolver,
		"rules":                   s.singboxRules(false),
	}
	s.applySingboxMode(route)
	dns := s.singboxDNS(false, false)
	if ResolvesSites(nodes[len(nodes)-1]) {
		s.resolveThroughVPN(route, dns)
		resolveRemoteDNS(dns)
		askWithoutUDP(dns, nodes)
	}
	s.reconcileDNSRuleSets(route, dns)
	cfg := map[string]interface{}{
		"log": s.singboxLogBlock(),
		"dns": dns,
		"inbounds": []interface{}{
			singboxInbound("http", "http-in", "127.0.0.1", httpPort, s.HTTPLogin),
			singboxInbound("socks", "socks-in", "127.0.0.1", socksPort, s.SOCKSLogin),
		},
		"outbounds": outs,
		"endpoints": eps,
		"route":     route,
	}
	s.relayDirectUDP(cfg)
	return cfg
}

// SingboxBehindTUN is XrayBehindTUN for the servers sing-box carries: a sing-box
// of its own behind the one with the adapter, which sends everything it receives
// to the server. Its connection to the server does not come back into the tunnel
// first, as xray's does: it is tied to the network card (auto_detect_interface).
// A WireGuard one is not (singboxEndpointWireGuard) and is let out by the
// server's address.
//
// The tunnel hands names over as they are, and what cannot send one on
// (ResolvesSites) asks the Remote DNS here, through the server. There is no other
// resolver in it: the servers' own names are looked up before any engine starts,
// and one asked for from here would come back through the tunnel. Nil when
// sing-box does not carry a node.
func (s *Session) SingboxBehindTUN(nodes []*link.Node, httpPort, socksPort int) map[string]interface{} {
	outs, eps := s.singboxEgress(nodes)
	if outs == nil {
		return nil
	}
	outs = slices.DeleteFunc(outs, func(o interface{}) bool { return o.(map[string]interface{})["type"] == "direct" })
	route := map[string]interface{}{"auto_detect_interface": true, "final": "proxy"}
	cfg := map[string]interface{}{
		"log": map[string]interface{}{"level": s.ServerLog, "timestamp": true},
		"inbounds": []interface{}{
			singboxInbound("http", "http-in", "127.0.0.1", httpPort, s.Hop),
			singboxInbound("socks", "socks-in", "127.0.0.1", socksPort, s.Hop),
		},
		"outbounds": outs,
		"endpoints": eps,
		"route":     route,
	}
	if ResolvesSites(nodes[len(nodes)-1]) {
		dns := map[string]interface{}{"strategy": s.dnsStrategy()}
		s.resolveThroughVPN(route, dns)
		resolveRemoteDNS(dns)
		askWithoutUDP(dns, nodes)
		cfg["dns"] = dns
	}
	return cfg
}

// BehindTUN is the engine behind HybridTUN's tunnel that has the server: xray or
// a second sing-box.
func (s *Session) BehindTUN(engine string, nodes []*link.Node, httpPort, socksPort int) map[string]interface{} {
	if engine == "singbox" {
		return s.SingboxBehindTUN(nodes, httpPort, socksPort)
	}
	return s.XrayBehindTUN(nodes, httpPort, socksPort)
}

// SingboxTUN builds the tunnel of the servers sing-box carries itself, one or a
// chain of them, in one process: instead of a socks outbound dialling another
// engine, the protocol's outbound dials the VPN server directly, bypassing the
// tunnel through auto_detect_interface. The interface, DNS, leak protection and
// the routing are HybridTUN's.
//
// The phone's (mobile). On a computer the tunnel is HybridTUN for every server:
// here another server is another process, and with it another adapter. Nil when
// sing-box does not carry a node.
func (s *Session) SingboxTUN(nodes []*link.Node, iface string) map[string]interface{} {
	outs, eps := s.singboxEgress(nodes)
	if outs == nil {
		return nil
	}
	for i, raw := range outs {
		if out := raw.(map[string]interface{}); out["type"] == "direct" {
			outs[i] = s.directOutbound()
		}
	}
	cfg := s.singboxTunnel(iface, nodes[0], s.singboxRules(true))
	cfg["outbounds"] = outs
	cfg["endpoints"] = eps
	if ResolvesSites(nodes[len(nodes)-1]) {
		dns := cfg["dns"].(map[string]interface{})
		// The programs of this computer come with an address. The other devices,
		// at the tunnel's proxy, come with a name.
		if s.Share != nil && s.LeakProtection && !s.chosenDNSAnswers() {
			s.resolveThroughVPN(cfg["route"].(map[string]interface{}), dns)
		}
		resolveRemoteDNS(dns)
	}
	refuseUncarried(cfg["route"].(map[string]interface{}), uncarriedUDP(nodes))
	askWithoutUDP(cfg["dns"].(map[string]interface{}), nodes)
	s.relayDirectUDP(cfg)
	return cfg
}

// HybridTUN builds the tunnel in front of an engine of its own (BehindTUN) that
// carries nodes and listens for the tunnel on socksPort: this sing-box owns the
// interface and routes, the other engine speaks the protocol.
func (s *Session) HybridTUN(nodes []*link.Node, iface string, socksPort int) map[string]interface{} {
	if len(nodes) == 0 {
		return nil
	}
	// Routing rules are shared with the single-process tunnel; build them via
	// the common helper. They carry the carve-out for Vair's own engines — the
	// one dialling the real server here, and whichever engine a running test has
	// started for the configuration it is measuring.
	rules := s.singboxRules(true)

	// Exclude the real VPN server IP from the tunnel. This sing-box can't
	// auto-exclude it (its outbound is a local SOCKS to 127.0.0.1 — the real
	// server is known to the engine behind it alone), so without this xray's own
	// connection to the server can be re-captured by the TUN and looped back
	// through the proxy. That loop manifests as an endless storm
	// of "creating connection to <server>" lines and 100% CPU even while idle.
	// The engine carve-out above is meant to prevent it, but process matching
	// on Windows is unreliable — with the gvisor stack the engine asks who owns
	// a connection before the connection exists, which is an upstream bug we
	// cannot fix from here. Pinning the server IP to direct is the backstop that
	// always holds. Prepended so it wins over `final: proxy`.
	var toServer map[string]interface{}
	if servers := hostPrefixes(nodes[0].Dials()...); s.ServerFiles != "" {
		toServer = map[string]interface{}{"rule_set": serversTag}
	} else if len(servers) > 0 {
		toServer = map[string]interface{}{"ip_cidr": servers}
	}
	if toServer != nil {
		direct := maps.Clone(toServer)
		direct["outbound"] = "direct"
		rules = append([]interface{}{direct}, rules...)
	}

	cfg := s.singboxTunnel(iface, nodes[0], rules)
	refused := uncarriedUDP(nodes)
	if s.ServerFiles != "" {
		addServerFiles(cfg, s.ServerFiles)
		refused = map[string]interface{}{"rule_set": noUDPTag}
	}
	refuseUncarried(cfg["route"].(map[string]interface{}), refused)
	askWithoutUDP(cfg["dns"].(map[string]interface{}), nodes)
	cfg["outbounds"] = []interface{}{
		map[string]interface{}{
			"type":        "socks",
			"tag":         "proxy",
			"server":      "127.0.0.1",
			"server_port": socksPort,
			"username":    s.Hop.User,
			"password":    s.Hop.Pass,
		},
		s.directOutbound(),
	}
	s.relayDirectUDP(cfg)
	if s.AutoRedirect && toServer != nil {
		// Not taken by the tunnel in the first place. A socket tied to the network
		// card (SingboxBehindTUN) keeps to the card when its UDP is marked for the
		// tunnel, and the kill-switch drops what leaves with that mark. Without an
		// outbound the rule holds in the kernel alone, and what has come into the
		// tunnel after all goes by the ones below.
		toServer["action"] = "bypass"
		route := cfg["route"].(map[string]interface{})
		route["rules"] = append([]interface{}{toServer}, route["rules"].([]interface{})...)
	}
	return cfg
}

// directOutbound is the way around a tunnel. What it is given by name — a
// program on "Apps without VPN" under FakeIP, another device at the tunnel's
// proxy — it looks up itself, and with IPv6 blocked it asks for IPv4 addresses
// only: the rule that refuses IPv6 (refusePublicIPv6) has seen a name, and a site
// with an IPv6 address alone would be dialled at it from here. Said here and not
// in the default resolver, which also answers for the servers
// (domainResolverBlock).
func (s *Session) directOutbound() map[string]interface{} {
	out := map[string]interface{}{"type": "direct", "tag": "direct"}
	if s.IPv6 == IPv6Blocked {
		out["domain_resolver"] = map[string]interface{}{"server": s.directResolver(), "strategy": "ipv4_only"}
	}
	return out
}

// directResolver is who a tunnel asks for the names it dials directly.
func (s *Session) directResolver() string {
	if s.LeakProtection {
		return "dns-direct"
	}
	return "dns-local"
}

// singboxTunnel is what the two tunnels share: all of the configuration but the
// way to the server, first being the one dialled from this machine.
//
// Two protections, each complete on its own (see settings docs):
//
//   - LeakProtection: the names of the sites behind the tunnel are resolved
//     through it (see singboxDNS), AND nothing else on the machine can ask a
//     resolver outside it. The second half is strict_route, which on Windows is
//     exactly that and nothing more: WFP filters that let the engine and the TUN
//     adapter through and stop port 53 everywhere else. Without it Windows sends
//     every lookup to the physical adapter's resolver as well, in parallel — a
//     trace of the adapter showed the tunnelled names reaching the provider's
//     resolver with protection on — so the switch promised what it did not keep
//     unless the kill-switch happened to be on too. strict_route used to follow
//     the kill-switch for that reason alone.
//   - The kill-switch: everything else. Vair's own block, put up with the
//     session (core, tunnelblock_windows.go); it needs LeakProtection on.
func (s *Session) singboxTunnel(iface string, first *link.Node, rules []interface{}) map[string]interface{} {
	// The interface takes an IPv6 address unless the user asked for v6 to go
	// around the tunnel. That address is what makes auto_route claim ::/0 — and
	// therefore what decides whether v6 can leave this machine outside the
	// tunnel at all. It is also what gives strict_route's filter something to
	// cover on the v6 side; without it the kill-switch was IPv4-only. A system
	// with IPv6 turned off takes no such address.
	addrs := []string{tunAddress4}
	if s.TunnelIPv6 {
		addrs = append(addrs, IPv6TunAddress)
	}
	tun := map[string]interface{}{
		"type":           "tun",
		"tag":            "tun-in",
		"interface_name": iface,
		"address":        addrs,
		"mtu":            s.MTU,
		"auto_route":     true,
		"strict_route":   s.LeakProtection, // on Windows: DNS filters only
		"stack":          s.Stack,
	}
	if s.Shared {
		tun["route_exclude_address"] = s.routedAround(first)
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
	route := map[string]interface{}{
		"auto_detect_interface":   true,
		"default_domain_resolver": domainResolverBlock(s.directResolver()),
		// No find_process: it is not what makes the engines' carve-out work. A
		// rule that names a process asks for the lookup itself; this option asks
		// for it on every connection whether a rule needs the answer or not, and
		// its only other use is putting a program name in the log. Upstream
		// leaves it off for the same reason.
		//
		// How much this actually saves, measured on a live tunnel rather than
		// assumed: 186 process lookups in 20 seconds with it off. The carve-out
		// rule asks for nearly all of them by itself. What is saved is the
		// traffic that never reaches that rule — hijacked DNS, and the packets
		// refused at the tunnel's own addresses — so this is a smaller win than
		// it looks, and worth having only because it costs nothing.
		"rules": rules,
	}
	s.applySingboxMode(route)
	dns := s.singboxDNS(s.LeakProtection, s.FakeIP)
	if s.chosenDNSAnswers() {
		s.resolveThroughVPN(route, dns)
	}
	s.reconcileDNSRuleSets(route, dns)

	return map[string]interface{}{
		// The level follows the settings, like every other generated sing-box
		// config. It was pinned to "warn" for most tunnels, the level at which the
		// engine says nothing about individual connections: the connections panel
		// had nothing to read there and the rule counters nothing to count,
		// however the two settings that are supposed to turn them on were set.
		"log":      s.singboxLogBlock(),
		"dns":      dns,
		"inbounds": append([]interface{}{tun}, s.shareInbounds()...),
		"route":    route,
	}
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

// shareInbounds are the HTTP and SOCKS listeners that let another device of the
// local network (a phone) use this machine's tunnel; none unless Share is set.
// This traffic runs through the SAME route.rules as the TUN, so it gets
// identical routing (RU-direct, blocked-through-VPN, custom domains…).
//
// Both take the user-facing logins, so what the user enters in Settings → Local
// proxy → Authentication is exactly what a phone enters in Telegram: no auth
// when the toggle is off, the chosen login/password when it's on. Previously
// SOCKS was hard-wired to the internal per-launch random password (unusable,
// since it's shown nowhere) and HTTP had no auth at all.
func (s *Session) shareInbounds() []interface{} {
	if s.Share == nil {
		return nil
	}
	return []interface{}{
		singboxInbound("http", "http-lan", s.Share.Bind, s.Share.HTTPPort, s.HTTPLogin),
		singboxInbound("socks", "socks-lan", s.Share.Bind, s.Share.SOCKSPort, s.SOCKSLogin),
	}
}
