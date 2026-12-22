package core

import "vair/internal/link"

// engineFor reports which backend handles a given protocol. xray covers the
// TCP-family (VLESS/VMess/Trojan/SS), sing-box owns the UDP-family
// (Hysteria2/TUIC) because xray-core's support there is patchy.
func engineFor(k link.NodeKind) string {
	switch k {
	case link.KindHysteria2, link.KindHysteria, link.KindTUIC, link.KindAnyTLS, link.KindWireGuard:
		return "singbox"
	default:
		return "xray"
	}
}

// engineForNode is the node-aware companion to engineFor. Besides the
// protocol-family split, what xray will not start runs on sing-box when
// sing-box can carry it (xrayRefusal: a Shadowsocks plugin or cipher xray has
// not got, the HTTP/2 and QUIC transports, VLESS and Trojan without TLS to a
// public address), and so does a configuration that turns the certificate
// check off.
func engineForNode(n *link.Node) string {
	if n == nil {
		return "xray"
	}
	if xrayRefusal(n) != "" && singboxOutboundForNode(n) != nil {
		return "singbox"
	}
	// A configuration that turns the certificate check off runs on sing-box,
	// which still allows it: xray 26 refuses to start with allowInsecure, so on
	// xray it could not connect at all. When sing-box cannot carry it (an
	// xray-only transport), it stays on xray with the certificate checked.
	if link.SkipsCertCheck(n) && singboxOutboundForNode(n) != nil {
		return "singbox"
	}
	if n.Kind == link.KindJSON && n.JSON != nil {
		return n.JSON.Engine // the engine the outbound was written for
	}
	return engineFor(n.Kind)
}

// chainEngine picks the engine for a chain, or returns why there isn't one.
//
// xray stays the default: its dialerProxy chain is what every existing chain
// runs on, and changing that for the sake of uniformity would be a change in
// behaviour for people who never asked for one. sing-box is used when a hop
// only it can carry — a WireGuard hop, which is an interface rather than an
// outbound and cannot be linked by an xray dialer at all.
func chainEngine(nodes []*link.Node) (string, string) {
	if len(nodes) < 2 {
		return "", "a chain needs at least 2 configs"
	}
	allXray, allSingbox := true, true
	for _, n := range nodes {
		if n == nil {
			return "", "unparseable config in selection"
		}
		// The node's own engine, not its kind's: a JSON outbound written for
		// sing-box, or a shadowsocks node with a plugin only sing-box runs,
		// is of a kind xray owns and cannot be dialled by an xray chain.
		if engineForNode(n) != "xray" || xrayOutboundForNode(n) == nil {
			allXray = false
		}
		if (singboxOutboundForNode(n) == nil && singboxEndpointForNode(n) == nil) || len(singboxCompanions(n)) > 0 {
			allSingbox = false // see singboxChainEgress
		}
	}
	switch {
	case allXray:
		return "xray", ""
	case allSingbox:
		return "singbox", ""
	}
	return "", "these configurations cannot be chained together — one of them is carried by an engine the others are not"
}

// nodeUnsupportedReason returns a non-empty human-readable reason when the
// node cannot be used as-is. Empty return means the node is usable. This is
// the single check point all runners (ping/speed/connect) call right after
// link.ParseNode so the row fails fast with a clear pill-text instead of waiting
// for xray to spawn and exit on a config it can't make sense of.
//
// Currently flags:
//   - SS nodes that use an external plugin (obfs-local, v2ray-plugin,
//     shadow-tls). xray-core does not run plugin binaries, and Vair doesn't
//     bundle them. A future stage could shell out to a plugin runner if we
//     ever ship one.
func nodeUnsupportedReason(n *link.Node) string {
	if n == nil {
		return ""
	}
	// Plugins sing-box can run natively (v2ray-plugin / obfs) are no longer a
	// hard failure — engineForNode routes them through sing-box, provided it
	// has the cipher too (below).
	if n.Kind == link.KindSS && n.SS != nil && n.SS.UnsupportedPlugin && !ssPluginSupportedBySingbox(n.SS.PluginName) {
		if n.SS.PluginName != "" {
			return "ss plugin not supported: " + n.SS.PluginName
		}
		return "ss plugin not supported"
	}
	// A pin xray cannot read stops xray with a line about its own config
	// parser. Said here instead, in the words of the link.
	if pin := link.CertPinOf(n); pin != "" && !link.ValidCertPins(pin) {
		return "pcs= is not a certificate's SHA-256: expected 64 hexadecimal characters"
	}
	if n.Kind == link.KindHysteria && n.Hysteria != nil && n.Hysteria.Protocol != "udp" {
		return link.HysteriaProtocolUnsupported
	}
	// What xray will not start goes to sing-box (engineForNode); where sing-box
	// cannot carry it either, xray would only stop with a line about its config
	// parser.
	if r := xrayRefusal(n); r != "" && singboxOutboundForNode(n) == nil {
		return r
	}
	return ""
}
