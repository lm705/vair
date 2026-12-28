package enginecfg

import "vair/internal/link"

// engineFor reports which backend handles a given protocol. xray covers the
// TCP-family (VLESS/VMess/Trojan/SS), sing-box owns the UDP-family
// (Hysteria2/TUIC). A node can be an exception: EngineForNode.
func engineFor(k link.NodeKind) string {
	switch k {
	case link.KindHysteria2, link.KindHysteria, link.KindTUIC, link.KindAnyTLS, link.KindWireGuard:
		return "singbox"
	default:
		return "xray"
	}
}

// The questions the engine is chosen by are about the server alone: whether an
// engine has an outbound for it. The settings change what is in one, never
// whether there is one.
func xrayRuns(n *link.Node) bool    { return new(Options).xrayOutbound(n) != nil }
func singboxRuns(n *link.Node) bool { return new(Options).singboxOutbound(n) != nil }

// singboxRunsHop reports whether sing-box carries a node as one of several
// hops. A hop that already dials through a companion (ShadowTLS) has its detour
// taken; it cannot also be dialled through the hop before it.
func singboxRunsHop(n *link.Node) bool {
	return (singboxRuns(n) || singboxEndpoint(n) != nil) && len(new(Options).singboxCompanions(n)) == 0
}

// EngineForNode is the node-aware companion to engineFor. Besides the
// protocol-family split, what xray will not start runs on sing-box when
// sing-box can carry it (xrayRefusal: a Shadowsocks plugin or cipher xray has
// not got, the HTTP/2 and QUIC transports, VLESS and Trojan without TLS to a
// public address), and so does a configuration that turns the certificate
// check off. The other way round, Hysteria2 with a certificate pin runs on
// xray, the only one of the two that checks it.
func EngineForNode(n *link.Node) string {
	if n == nil {
		return "xray"
	}
	if xrayRefusal(n) != "" && singboxRuns(n) {
		return "singbox"
	}
	// A configuration that turns the certificate check off runs on sing-box,
	// which still allows it: xray 26 refuses to start with allowInsecure, so on
	// xray it could not connect at all. When sing-box cannot carry it (an
	// xray-only transport), it stays on xray with the certificate checked.
	if link.SkipsCertCheck(n) && singboxRuns(n) {
		return "singbox"
	}
	if n.Hysteria2 != nil && n.Hysteria2.PinSHA256 != "" {
		return "xray"
	}
	if n.Kind == link.KindJSON && n.JSON != nil {
		return n.JSON.Engine // the engine the outbound was written for
	}
	return engineFor(n.Kind)
}

// ChainEngine picks the engine for a chain, or returns why there isn't one.
//
// xray stays the default: its dialerProxy chain is what every existing chain
// runs on, and changing that for the sake of uniformity would be a change in
// behaviour for people who never asked for one. sing-box is used when a hop
// only it can carry — a WireGuard hop, which is an interface rather than an
// outbound and cannot be linked by an xray dialer at all.
func ChainEngine(nodes []*link.Node) (string, string) {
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
		if EngineForNode(n) != "xray" || !xrayRuns(n) {
			allXray = false
		}
		if !singboxRunsHop(n) {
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

// UnsupportedReason returns a non-empty human-readable reason when the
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
func UnsupportedReason(n *link.Node) string {
	if n == nil {
		return ""
	}
	// Plugins sing-box can run natively (v2ray-plugin / obfs) are no longer a
	// hard failure — EngineForNode routes them through sing-box, provided it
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
		if n.Kind == link.KindHysteria2 {
			return "pinSHA256= is not a certificate's SHA-256: expected 64 hexadecimal characters"
		}
		return "pcs= is not a certificate's SHA-256: expected 64 hexadecimal characters"
	}
	if n.Hysteria2 != nil && n.Hysteria2.ECH != "" && !link.ValidECHConfig(n.Hysteria2.ECH) {
		return "ech= is not an ECH configuration: expected base64"
	}
	if n.JSON != nil && n.JSON.Engine == "singbox" && link.ECHLookedUp(n.JSON) {
		return "tls.ech has no config: sing-box would ask for it by the server's name in plain DNS"
	}
	if n.Kind == link.KindHysteria && n.Hysteria != nil && n.Hysteria.Protocol != "udp" {
		return link.HysteriaProtocolUnsupported
	}
	// What xray will not start goes to sing-box (EngineForNode); where sing-box
	// cannot carry it either, xray would only stop with a line about its config
	// parser.
	if r := xrayRefusal(n); r != "" && !singboxRuns(n) {
		return r
	}
	if EngineForNode(n) == "xray" {
		return xrayStops(n)
	}
	return ""
}

// HelloFingerprint is the browser whose ClientHello the first of nodes gets, the
// only one the provider sees: the link's own, or the one in the settings. Empty
// without such a handshake (WireGuard, SSH, everything over QUIC, a server
// without TLS). It is read from what the engine is given, so that it says what
// is sent.
func (o *Options) HelloFingerprint(nodes []*link.Node) string {
	if len(nodes) == 0 || nodes[0].Handshake().Kind != link.TLSHandshake {
		return ""
	}
	n := nodes[0]
	engine := EngineForNode(n)
	if len(nodes) > 1 {
		if halves, _ := SplitChain(nodes); len(halves) > 0 {
			engine = halves[0].Engine
		}
	}
	if engine == "xray" {
		stream, _ := o.xrayOutbound(n)["streamSettings"].(map[string]interface{})
		for _, key := range []string{"tlsSettings", "realitySettings"} {
			if tls, ok := stream[key].(map[string]interface{}); ok {
				// xray's own default, for a configuration in JSON that names none.
				return link.FirstNonEmpty(link.JSONStr(tls["fingerprint"]), "chrome")
			}
		}
		return ""
	}
	dials := o.singboxOutbound(n)
	if c := o.singboxCompanions(n); len(c) > 0 {
		dials, _ = c[0].(map[string]interface{}) // the handshake is ShadowTLS's
	}
	tls, _ := dials["tls"].(map[string]interface{})
	utls, _ := tls["utls"].(map[string]interface{})
	if on, _ := utls["enabled"].(bool); !on {
		return ""
	}
	return link.FirstNonEmpty(link.JSONStr(utls["fingerprint"]), "chrome")
}
