package core

import (
	"fmt"
	"strings"
	"vair/internal/link"
)

// ─────────────────────────── xray config builders ───────────────
//
// The full xray config is assembled from independent pieces:
//   xrayShell           — log + inbounds (HTTP always, SOCKS if persistent) + sniffing.
//   xrayStreamSettings  — transport (ws/grpc/h2/...) + security (tls/reality).
//                         Reused by every TCP-family outbound (VLESS/VMess/Trojan).
//   xrayOutboundXxx     — protocol-specific outbound stanza.
//   xrayRoutingForProxy — routing rules for persistent (proxy/TUN) sessions,
//                         honours Russian-sites and direct-domains settings.
//   buildXrayConfigForNode — dispatcher that glues all of the above by Node.Kind.
//
// In `httpPort, socksPort`: socksPort > 0 selects "persistent" mode (both
// inbounds + routing rules). socksPort <= 0 is "test" mode (HTTP-only,
// no routing — measurePing/measureSpeed connect directly through HTTP).

// xrayShell returns the per-session config base (log + inbounds + direct +
// block + freedom). The caller appends the proxy outbound and (optionally)
// the routing section. Sniffing is enabled only in persistent mode so that
// the test path stays as minimal as possible.
func xrayShell(httpPort, socksPort int, socksUser, socksPass, httpUser, httpPass string) map[string]interface{} {
	persistent := socksPort > 0
	sniffing := map[string]interface{}{
		"enabled":      persistent,
		"destOverride": []string{"http", "tls", "quic"},
	}
	// HTTP auth: a non-empty username adds a Basic-auth account to the HTTP
	// listener (mirrors the SOCKS auth below). Empty = open, as before. Only the
	// user-facing proxy passes credentials here; the internal TUN handoff / test
	// path pass "" (no auth needed on 127.0.0.1-only internal ports).
	httpSettings := map[string]interface{}{}
	if httpUser != "" {
		httpSettings["accounts"] = []interface{}{
			map[string]interface{}{"user": httpUser, "pass": httpPass},
		}
	}
	inbounds := []interface{}{
		map[string]interface{}{
			"tag": "http", "listen": "127.0.0.1", "port": httpPort,
			"protocol": "http",
			"settings": httpSettings,
			"sniffing": sniffing,
		},
	}
	if persistent {
		// SOCKS auth: a non-empty username requires password auth on the local
		// SOCKS listener so other local apps can't use the proxy or probe the VPN
		// server; an empty username means no auth. The internal TUN handoff always
		// passes credentials, so this only affects the user-facing proxy listener.
		socksSettings := map[string]interface{}{"udp": true}
		if socksUser != "" {
			socksSettings["auth"] = "password"
			socksSettings["accounts"] = []interface{}{
				map[string]interface{}{"user": socksUser, "pass": socksPass},
			}
		} else {
			socksSettings["auth"] = "noauth"
		}
		inbounds = append(inbounds, map[string]interface{}{
			"tag": "socks", "listen": "127.0.0.1", "port": socksPort,
			"protocol": "socks",
			"settings": socksSettings,
			"sniffing": sniffing,
		})
	}
	return map[string]interface{}{
		"log":      xrayLogConfig(),
		"inbounds": inbounds,
		// Outbounds are filled in by the dispatcher: [proxy, direct, block].
		"outbounds": []interface{}{
			// placeholder for proxy — dispatcher overwrites index 0
			nil,
			// freedom's own "domainStrategy" is deprecated in xray 26; the dial's
			// sockopt is where it lives now.
			map[string]interface{}{"tag": "direct", "protocol": "freedom",
				"settings": map[string]interface{}{},
				"streamSettings": map[string]interface{}{
					"sockopt": map[string]interface{}{"domainStrategy": xrayDirectDomainStrategy()}}},
			map[string]interface{}{"tag": "block", "protocol": "blackhole", "settings": map[string]interface{}{}},
		},
	}
}

// xrayStreamSettings builds the shared streamSettings stanza of the xray
// TCP-family outbounds (VLESS, Trojan, VMess): the transport (ws, grpc, xhttp,
// mKCP, …) and the security (TLS, REALITY), for xray 26.
//
// What xray 26 changed, and is reflected here:
//   - mKCP's header and seed moved to finalmask. kcpSettings.header and .seed
//     are still parsed and then ignored, so writing them made a config that
//     starts and never connects; the old obfuscation is an explicit
//     "mkcp-legacy" udp mask now (xrayKCPFinalMask).
//   - ws's Host belongs in its own "host" field; inside "headers" it is
//     deprecated.
//   - The HTTP/2 and QUIC transports are gone. Such links run on sing-box
//     (xrayRefusal); httpSettings is still written for the one that cannot,
//     which nodeUnsupportedReason reports before xray is asked.
//   - New link parameters: grpc authority=, xhttp extra=, a finalmask (fm=),
//     ECH (ech=) and REALITY's ML-DSA-65 check (pqv=). sing-box has none of
//     them, so a link carrying one stays on xray.
func xrayStreamSettings(sp *link.StreamParams) map[string]interface{} {
	network := sp.TransportName()
	security := sp.Security
	if security == "" {
		security = "none"
	}
	stream := map[string]interface{}{"network": network, "security": security}
	switch network {
	case "tcp":
		// The tcp "http" disguise: one fake HTTP/1.1 request ahead of the stream,
		// and one fake response ahead of the answer.
		if sp.HeaderType == "http" {
			req := map[string]interface{}{"path": []string{link.FirstNonEmpty(sp.Path, "/")}}
			if hosts := link.SplitALPN(sp.Host2); len(hosts) > 0 {
				req["headers"] = map[string]interface{}{"Host": hosts}
			}
			stream["tcpSettings"] = map[string]interface{}{
				"header": map[string]interface{}{"type": "http", "request": req},
			}
		}
	case "ws":
		ws := map[string]interface{}{"path": sp.Path}
		if sp.Host2 != "" {
			ws["host"] = sp.Host2
		}
		stream["wsSettings"] = ws
	case "grpc":
		// multi is one connection carrying many streams; gun is one per stream.
		// The server decides which it speaks, so this has to be settable rather
		// than assumed — a mismatch fails the handshake with nothing useful said.
		g := map[string]interface{}{
			"serviceName": sp.ServiceName,
			"multiMode":   strings.EqualFold(sp.Mode, "multi"),
		}
		if sp.Authority != "" {
			g["authority"] = sp.Authority
		}
		stream["grpcSettings"] = g
	case "h2":
		h2 := map[string]interface{}{"path": sp.Path}
		if hosts := link.SplitALPN(sp.Host2); len(hosts) > 0 {
			h2["host"] = hosts
		}
		stream["httpSettings"] = h2
	case "httpupgrade":
		hu := map[string]interface{}{"path": sp.Path}
		if sp.Host2 != "" {
			hu["host"] = sp.Host2
		}
		stream["httpupgradeSettings"] = hu
	case "xhttp":
		sh := map[string]interface{}{"path": sp.Path}
		if sp.Host2 != "" {
			sh["host"] = sp.Host2
		}
		// xhttp's own mode: auto (the server decides), packet-up, stream-up,
		// stream-one. Left out entirely when unset, which is auto.
		if sp.Mode != "" {
			sh["mode"] = sp.Mode
		}
		// extra= carries the rest of xhttpSettings (padding, xmux, a separate
		// download leg…) as a JSON object, which xray merges.
		if extra := link.JSONObject(sp.Extra); extra != nil {
			sh["extra"] = extra
		}
		stream["xhttpSettings"] = sh
	case "kcp":
		// mKCP is UDP pretending to be something else: the header type is the
		// disguise (a "wechat-video" stream, a DTLS one) and the seed a shared
		// secret without which the far end sees noise. Both are part of the
		// address, not tuning — get either wrong and nothing connects.
		stream["kcpSettings"] = map[string]interface{}{}
		stream["finalmask"] = xrayKCPFinalMask(sp.HeaderType, sp.Seed, sp.Host2)
	}
	// A finalmask from the link is the whole description: it wins over the one
	// derived for mKCP above.
	if fm := link.JSONObject(sp.FinalMask); fm != nil {
		stream["finalmask"] = fm
	}
	// Fall back to the configured uTLS fingerprint (default "chrome") when the
	// config carries no fp=. Without a fingerprint xray uses Go's TLS stack,
	// which DPI can fingerprint; a chrome ClientHello is the camouflage the
	// ecosystem settled on. A config's explicit fp= still wins.
	fingerprint := sp.Fingerprint
	if fingerprint == "" {
		fingerprint = currentTLSFingerprint()
	}
	switch security {
	case "tls":
		// No "allowInsecure": xray 26 refuses to start with it set, and a
		// configuration that asks for it runs on sing-box instead (see
		// link.SkipsCertCheck). What xray offers in its place is the pin.
		tls := map[string]interface{}{"serverName": sp.TLSServerName(), "fingerprint": fingerprint}
		if alpn := link.SplitALPN(sp.ALPN); len(alpn) > 0 {
			tls["alpn"] = alpn
		}
		if sp.PinnedCertSHA256 != "" {
			tls["pinnedPeerCertSha256"] = sp.PinnedCertSHA256
		}
		if sp.VerifyCertName != "" {
			tls["verifyPeerCertByName"] = sp.VerifyCertName
		}
		if sp.ECH != "" {
			tls["echConfigList"] = sp.ECH
		}
		stream["tlsSettings"] = tls
	case "reality":
		r := map[string]interface{}{
			"serverName": sp.SNI, "fingerprint": fingerprint,
			"publicKey": sp.PublicKey, "shortId": sp.ShortID, "spiderX": sp.SpiderX,
		}
		if sp.Mldsa65Verify != "" {
			r["mldsa65Verify"] = sp.Mldsa65Verify
		}
		stream["realitySettings"] = r
	}
	return stream
}

// kcpLegacyHeaders maps a link's mKCP headerType to the matching mkcp-legacy
// disguise.
var kcpLegacyHeaders = map[string]string{
	"srtp":         "srtp",
	"utp":          "utp",
	"wechat-video": "wechat",
	"wechat":       "wechat",
	"dtls":         "dtls",
	"wireguard":    "wireguard",
	"dns":          "dns",
}

// xrayKCPFinalMask is the finalmask that reproduces an old-style mKCP link, as
// v2rayN writes it. Innermost first, as FinalMask orders its masks: the cipher
// (AES-128-GCM keyed by the seed, or with no seed the old default XOR), then
// the header disguise around it. For the "dns" disguise, value is the domain
// it queries — host= in the link.
func xrayKCPFinalMask(headerType, seed, host string) map[string]interface{} {
	cipher := map[string]interface{}{"type": "mkcp-legacy"}
	if seed != "" {
		cipher["settings"] = map[string]interface{}{"value": seed}
	}
	udp := []interface{}{cipher}
	if h, ok := kcpLegacyHeaders[strings.ToLower(strings.TrimSpace(headerType))]; ok {
		settings := map[string]interface{}{"header": h}
		if h == "dns" && host != "" {
			settings["value"] = host
		}
		udp = append(udp, map[string]interface{}{"type": "mkcp-legacy", "settings": settings})
	}
	return map[string]interface{}{"udp": udp}
}

// xrayOutboundVless builds the xray outbound stanza for a VLESS node.
func xrayOutboundVless(p *link.VlessParams) map[string]interface{} {
	user := map[string]interface{}{"id": p.UUID, "encryption": "none"}
	if p.HasEncryption() {
		// VLESS Encryption (mlkem768x25519plus.…): xray counts it as
		// encryption, so such a link connects without TLS even to a public
		// address (xrayRefusesPlaintext).
		user["encryption"] = p.Encryption
	}
	if p.Flow != "" {
		user["flow"] = p.Flow
	}
	settings := map[string]interface{}{
		"vnext": []interface{}{map[string]interface{}{
			"address": p.Host, "port": p.Port, "users": []interface{}{user},
		}},
	}
	return map[string]interface{}{
		"tag":            "proxy",
		"protocol":       "vless",
		"settings":       settings,
		"streamSettings": xrayStreamSettings(&p.StreamParams),
	}
}

// xrayOutboundTrojan builds the xray outbound stanza for a Trojan node.
// xray's trojan outbound uses `servers: [{address, port, password}]` (note:
// "servers", not "vnext" — the schema differs from VLESS/VMess).
func xrayOutboundTrojan(p *link.TrojanParams) map[string]interface{} {
	settings := map[string]interface{}{
		"servers": []interface{}{
			map[string]interface{}{
				"address":  p.Host,
				"port":     p.Port,
				"password": p.Password,
			},
		},
	}
	return map[string]interface{}{
		"tag":            "proxy",
		"protocol":       "trojan",
		"settings":       settings,
		"streamSettings": xrayStreamSettings(&p.StreamParams),
	}
}

// xrayOutboundVmess builds the xray outbound stanza for a VMess node.
// xray's vmess outbound uses `vnext: [{address, port, users: [{id, alterId,
// security}]}]` (similar to VLESS, with `alterId` + `security` per-user
// instead of VLESS's `encryption` + `flow`).
func xrayOutboundVmess(p *link.VmessParams) map[string]interface{} {
	user := map[string]interface{}{
		"id":       p.UUID,
		"alterId":  p.AlterID,
		"security": p.Scy,
	}
	settings := map[string]interface{}{
		"vnext": []interface{}{map[string]interface{}{
			"address": p.Host, "port": p.Port, "users": []interface{}{user},
		}},
	}
	// VMess has no REALITY: the parsers fold its security to tls or none and
	// read no REALITY keys, so the shared builder writes TLS or nothing.
	return map[string]interface{}{
		"tag":            "proxy",
		"protocol":       "vmess",
		"settings":       settings,
		"streamSettings": xrayStreamSettings(&p.StreamParams),
	}
}

// xrayOutboundShadowsocks builds the xray outbound stanza for a Shadowsocks
// node (covers both legacy SS ciphers and SS2022 — xray-core's
// `protocol: "shadowsocks"` handles them interchangeably as of 1.8+).
//
// Shape: `servers: [{address, port, method, password, uot: true}]`. No
// `streamSettings.security`/transport — SS is raw TCP, the cipher *is* the
// security layer. uot=true (UDP-over-TCP) lets UDP-dependent traffic (QUIC,
// DNS) tunnel through even on TCP-only paths; harmless when not needed.
//
// Plugin-bearing nodes (UnsupportedPlugin=true) reach this point only if
// the connect path forgot to fail-fast. We still emit a config (so users
// who add an external plugin runner manually can experiment), but obfs/
// v2ray-plugin/shadow-tls won't activate without their respective binaries.
func xrayOutboundShadowsocks(p *link.SSParams) map[string]interface{} {
	settings := map[string]interface{}{
		"servers": []interface{}{
			map[string]interface{}{
				"address":  p.Host,
				"port":     p.Port,
				"method":   p.Method,
				"password": p.Password,
				"uot":      true,
			},
		},
	}
	return map[string]interface{}{
		"tag":      "proxy",
		"protocol": "shadowsocks",
		"settings": settings,
		// Explicit naked-TCP streamSettings — xray defaults are fine, but
		// being explicit avoids surprises when global stream defaults change.
		"streamSettings": map[string]interface{}{"network": "tcp", "security": "none"},
	}
}

// buildXrayConfigForNode is the protocol-dispatching entry point. Returns
// nil if n.Kind is not an xray-handled protocol — callers should check
// engineFor(n.Kind) first to route UDP-family protocols to sing-box.
func buildXrayConfigForNode(n *link.Node, httpPort, socksPort int, socksUser, socksPass, httpUser, httpPass string) map[string]interface{} {
	if n == nil {
		return nil
	}
	ob := xrayOutboundForNode(n)
	if ob == nil {
		// Not an xray protocol; caller bug.
		return nil
	}
	cfg := xrayShell(httpPort, socksPort, socksUser, socksPass, httpUser, httpPass)
	outbounds := cfg["outbounds"].([]interface{})
	outbounds[0] = ob
	cfg["outbounds"] = outbounds
	if socksPort > 0 {
		cfg["routing"] = xrayRoutingForProxy()
		applyXrayProxyDNS(cfg)
	}
	return cfg
}

// xrayOutboundForNode returns the bare proxy outbound stanza for an
// xray-handled node (VLESS/VMess/Trojan/SS), tagged "proxy". Returns nil for
// non-xray protocols. Factored out of buildXrayConfigForNode so the chain
// builder can assemble several of these into one config.
func xrayOutboundForNode(n *link.Node) map[string]interface{} {
	if n == nil {
		return nil
	}
	switch n.Kind {
	case link.KindVLESS:
		return applyXrayMux(xrayOutboundVless(n.Vless), n)
	case link.KindTrojan:
		return xrayOutboundTrojan(n.Trojan)
	case link.KindVMess:
		return applyXrayMux(xrayOutboundVmess(n.Vmess), n)
	case link.KindSS:
		return xrayOutboundShadowsocks(n.SS)
	case link.KindSOCKS, link.KindHTTP:
		return xrayOutboundProxy(n.Proxy)
	case link.KindJSON:
		return link.JSONOutboundFor(n.JSON, "xray")
	}
	return nil
}

// buildXrayChainConfig assembles a multi-hop ("chain") xray config. Order is
// user-meaningful: nodes[0] is the ENTRY hop (first server your machine dials),
// nodes[len-1] is the EXIT hop (the server that egresses to the internet — its
// IP is what sites see). Traffic path: you → nodes[0] → … → nodes[len-1] → net.
//
// xray wiring (this is the part that's easy to get backwards):
//   - The routing rule sends traffic to the outbound tagged "proxy" — and that
//     outbound is the one that egresses, i.e. the EXIT. So the EXIT (nodes[last])
//     gets tag "proxy".
//   - An outbound reaches ITS OWN server through streamSettings.sockopt.
//     dialerProxy. So each hop i (i>=1) dials through hop i-1: the connection to
//     hop i's server is tunnelled via the previous hop. The ENTRY (nodes[0]) has
//     no dialerProxy — your machine dials it directly.
//
// Concretely for [Czech, NL]: Czech=entry (tag hop0, no dialer), NL=exit
// (tag "proxy", dialerProxy=hop0). Routing → "proxy" (NL). NL's link to the NL
// server is dialed through Czech, and Czech is dialed directly. Net path:
// you → Czech → NL → internet; exit IP = NL.
//
// All nodes MUST be xray-family (see chainEngine). A nil/empty list or
// any non-xray node returns nil.
func buildXrayChainConfig(nodes []*link.Node, httpPort, socksPort int, socksUser, socksPass, httpUser, httpPass string) map[string]interface{} {
	if len(nodes) == 0 {
		return nil
	}
	if len(nodes) == 1 {
		return buildXrayConfigForNode(nodes[0], httpPort, socksPort, socksUser, socksPass, httpUser, httpPass)
	}
	cfg := xrayShell(httpPort, socksPort, socksUser, socksPass, httpUser, httpPass)
	shell := cfg["outbounds"].([]interface{})
	// shell layout: [proxy-placeholder(nil), direct, block]. Keep direct+block.
	direct, block := shell[1], shell[2]

	last := len(nodes) - 1
	// Tag each hop: the exit (routing target) is "proxy"; the others "hop{i}".
	tagFor := func(i int) string {
		if i == last {
			return "proxy"
		}
		return fmt.Sprintf("hop%d", i)
	}

	hops := make([]interface{}, 0, len(nodes))
	for i, n := range nodes {
		ob := xrayOutboundForNode(n)
		if ob == nil {
			return nil // non-xray node slipped through — caller must pre-validate
		}
		ob["tag"] = tagFor(i)
		// Every hop except the entry dials through the PREVIOUS hop.
		if i > 0 {
			ss, _ := ob["streamSettings"].(map[string]interface{})
			if ss == nil {
				ss = map[string]interface{}{}
				ob["streamSettings"] = ss
			}
			sockopt, _ := ss["sockopt"].(map[string]interface{})
			if sockopt == nil {
				sockopt = map[string]interface{}{}
				ss["sockopt"] = sockopt
			}
			sockopt["dialerProxy"] = tagFor(i - 1)
		}
		hops = append(hops, ob)
	}
	// Final outbound list: [hop0(entry), …, proxy(exit), direct, block].
	outs := make([]interface{}, 0, len(hops)+2)
	outs = append(outs, hops...)
	outs = append(outs, direct, block)
	cfg["outbounds"] = outs
	if socksPort > 0 {
		cfg["routing"] = xrayRoutingForProxy()
		applyXrayProxyDNS(cfg)
	}
	return cfg
}

// xrayOutboundProxy builds the xray outbound. Both protocols take the same
// shape: one server, one optional account.
func xrayOutboundProxy(p *link.ProxyParams) map[string]interface{} {
	server := map[string]interface{}{"address": p.Host, "port": p.Port}
	if p.User != "" || p.Password != "" {
		server["users"] = []interface{}{map[string]interface{}{"user": p.User, "pass": p.Password}}
	}
	proto := "socks"
	if p.Kind == link.KindHTTP {
		proto = "http"
	}
	out := map[string]interface{}{
		"protocol": proto,
		"settings": map[string]interface{}{"servers": []interface{}{server}},
		"tag":      "proxy",
	}
	if p.TLS {
		// No allowInsecure: xray 26 refuses it, and a proxy that asks for it
		// runs on sing-box (engineForNode). The handshake has the browser shape
		// from Settings, as every other TLS configuration does.
		tls := map[string]interface{}{"fingerprint": currentTLSFingerprint()}
		if sni := p.SNI; sni != "" {
			tls["serverName"] = sni
		} else {
			tls["serverName"] = p.Host
		}
		out["streamSettings"] = map[string]interface{}{
			"network":     "tcp",
			"security":    "tls",
			"tlsSettings": tls,
		}
	}
	return out
}
