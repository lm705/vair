package enginecfg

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
//   xrayRouting         — routing rules of a proxy session (xrayroute.go).
//
// Xray, XrayBehindTUN and XrayTest put them together.

// xrayShell returns the per-session config base (log + inbounds + direct +
// block + freedom). The caller appends the proxy outbound and (optionally)
// the routing section. Sniffing is enabled only in persistent mode so that
// the test path stays as minimal as possible.
func (o *Options) xrayShell(httpPort, socksPort int, http, socks Login) map[string]interface{} {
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
	if http.User != "" {
		httpSettings["accounts"] = []interface{}{
			map[string]interface{}{"user": http.User, "pass": http.Pass},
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
		if socks.User != "" {
			socksSettings["auth"] = "password"
			socksSettings["accounts"] = []interface{}{
				map[string]interface{}{"user": socks.User, "pass": socks.Pass},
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
		"log":      map[string]interface{}{"loglevel": o.XrayLog},
		"inbounds": inbounds,
		// Outbounds are filled in by the dispatcher: [proxy, direct, block].
		"outbounds": []interface{}{
			// placeholder for proxy — dispatcher overwrites index 0
			nil,
			// freedom's own "domainStrategy" is deprecated in xray 26; the dial's
			// sockopt is where it lives now.
			map[string]interface{}{"tag": "direct", "protocol": "freedom",
				"settings": o.xrayDirectSettings(),
				"streamSettings": map[string]interface{}{
					"sockopt": map[string]interface{}{"domainStrategy": o.xrayDirectStrategy()}}},
			map[string]interface{}{"tag": "block", "protocol": "freedom", "settings": map[string]interface{}{
				"firewall": []interface{}{map[string]interface{}{"action": "block", "delay": 0}}}},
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
//     which UnsupportedReason reports before xray is asked.
//   - New link parameters: grpc authority=, xhttp extra=, a finalmask (fm=),
//     ECH (ech=) and REALITY's ML-DSA-65 check (pqv=). sing-box has none of
//     them, so a link carrying one stays on xray.
func (o *Options) xrayStreamSettings(sp *link.StreamParams) map[string]interface{} {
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
		fingerprint = o.Fingerprint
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
func (o *Options) xrayOutboundVless(p *link.VlessParams) map[string]interface{} {
	settings := map[string]interface{}{"address": p.Host, "port": p.Port, "id": p.UUID, "encryption": "none"}
	if p.HasEncryption() {
		// VLESS Encryption (mlkem768x25519plus.…): xray counts it as
		// encryption, so such a link connects without TLS even to a public
		// address (xrayRefusesPlaintext).
		settings["encryption"] = p.Encryption
	}
	if p.Flow != "" {
		settings["flow"] = p.Flow
	}
	return map[string]interface{}{
		"tag":            "proxy",
		"protocol":       "vless",
		"settings":       settings,
		"streamSettings": o.xrayStreamSettings(&p.StreamParams),
	}
}

// xrayOutboundTrojan builds the xray outbound stanza for a Trojan node.
func (o *Options) xrayOutboundTrojan(p *link.TrojanParams) map[string]interface{} {
	settings := map[string]interface{}{"address": p.Host, "port": p.Port, "password": p.Password}
	return map[string]interface{}{
		"tag":            "proxy",
		"protocol":       "trojan",
		"settings":       settings,
		"streamSettings": o.xrayStreamSettings(&p.StreamParams),
	}
}

// xrayOutboundVmess builds the xray outbound stanza for a VMess node.
func (o *Options) xrayOutboundVmess(p *link.VmessParams) map[string]interface{} {
	settings := map[string]interface{}{"address": p.Host, "port": p.Port, "id": p.UUID, "security": p.Scy}
	// VMess has no REALITY: the parsers fold its security to tls or none and
	// read no REALITY keys, so the shared builder writes TLS or nothing.
	return map[string]interface{}{
		"tag":            "proxy",
		"protocol":       "vmess",
		"settings":       settings,
		"streamSettings": o.xrayStreamSettings(&p.StreamParams),
	}
}

// xrayOutboundShadowsocks builds the xray outbound stanza for a Shadowsocks
// node (covers both legacy SS ciphers and SS2022 — xray-core's
// `protocol: "shadowsocks"` handles them interchangeably as of 1.8+).
//
// No `streamSettings.security`/transport — SS is raw TCP, the cipher *is* the
// security layer.
//
// Plugin-bearing nodes (UnsupportedPlugin=true) reach this point only if
// the connect path forgot to fail-fast. We still emit a config (so users
// who add an external plugin runner manually can experiment), but obfs/
// v2ray-plugin/shadow-tls won't activate without their respective binaries.
func xrayOutboundShadowsocks(p *link.SSParams) map[string]interface{} {
	settings := map[string]interface{}{"address": p.Host, "port": p.Port, "method": p.Method, "password": p.Password}
	return map[string]interface{}{
		"tag":      "proxy",
		"protocol": "shadowsocks",
		"settings": settings,
		// Explicit naked-TCP streamSettings — xray defaults are fine, but
		// being explicit avoids surprises when global stream defaults change.
		"streamSettings": map[string]interface{}{"network": "tcp", "security": "none"},
	}
}

// XrayTest is the configuration a ping or a speed test runs a server with: one
// HTTP listener and the server's outbound, no routing. Nil for a server xray
// has no outbound for (EngineForNode).
func (o *Options) XrayTest(n *link.Node, httpPort int) map[string]interface{} {
	return o.xrayConfig([]*link.Node{n}, httpPort, 0, Login{}, Login{})
}

// Xray is the configuration of a proxy session, over one server or a chain of
// them: the listeners the user's programs connect to, with the logins set for
// them, and the routing. Nil when a server is not one xray carries.
func (s *Session) Xray(nodes []*link.Node, httpPort, socksPort int) map[string]interface{} {
	cfg := s.xrayConfig(nodes, httpPort, socksPort, s.HTTPLogin, s.SOCKSLogin)
	if cfg == nil {
		return nil
	}
	cfg["routing"] = s.xrayRouting()
	s.applyXrayDNS(cfg)
	s.relayDirectUDPXray(cfg)
	return cfg
}

// XrayBehindTUN is the xray that the tunnel hands its proxied traffic to
// (HybridTUN) when xray carries the server. The split between VPN and direct is made by sing-box, so this
// one sends everything it receives to the server: with the routing of a proxy
// session a connection, or a DNS query over HTTPS, could leave by its direct
// outbound, past the VPN.
//
// Both listeners take the login of the hop between the engines, the HTTP one
// too, which nothing dials: unused is not the same as closed, and a listener
// without a login carries whatever any program on the machine sends it.
func (s *Session) XrayBehindTUN(nodes []*link.Node, httpPort, socksPort int) map[string]interface{} {
	cfg := s.xrayConfig(nodes, httpPort, socksPort, s.Hop, s.Hop)
	if cfg == nil {
		return nil
	}
	cfg["routing"] = map[string]interface{}{
		"domainStrategy": "AsIs",
		"rules": []interface{}{
			map[string]interface{}{"type": "field", "network": "tcp,udp", "outboundTag": "proxy"},
		},
	}
	// The name in a connection's handshake would replace the address it was made
	// to, and the VPN server's resolver the one the user picked
	// (chosenDNSAnswers).
	if s.chosenDNSAnswers() {
		for _, in := range cfg["inbounds"].([]interface{}) {
			delete(in.(map[string]interface{}), "sniffing")
		}
	}
	return cfg
}

// xrayConfig is what every xray configuration here starts from: the listeners
// and the outbounds, without routing. socksPort 0 is a test: an HTTP listener
// alone.
//
// More than one node is a chain. Order is user-meaningful: nodes[0] is the
// ENTRY hop (first server your machine dials), nodes[len-1] is the EXIT hop
// (the server that egresses to the internet — its IP is what sites see).
// Traffic path: you → nodes[0] → … → nodes[len-1] → net.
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
// All nodes MUST be xray-family (see ChainEngine). A nil/empty list or
// any non-xray node returns nil.
func (o *Options) xrayConfig(nodes []*link.Node, httpPort, socksPort int, http, socks Login) map[string]interface{} {
	if len(nodes) == 0 {
		return nil
	}
	cfg := o.xrayShell(httpPort, socksPort, http, socks)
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
		ob := o.xrayOutbound(n)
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
			sockopt["penetrate"] = true // an xhttp download half too, which has a sockopt of its own
		}
		hops = append(hops, ob)
	}
	// Final outbound list: [hop0(entry), …, proxy(exit), direct, block].
	outs := make([]interface{}, 0, len(hops)+2)
	outs = append(outs, hops...)
	outs = append(outs, direct, block)
	cfg["outbounds"] = outs
	return cfg
}

// xrayOutbound returns the bare proxy outbound stanza for an
// xray-handled node (VLESS/VMess/Trojan/SS), tagged "proxy". Returns nil for
// non-xray protocols.
func (o *Options) xrayOutbound(n *link.Node) map[string]interface{} {
	if n == nil {
		return nil
	}
	switch n.Kind {
	case link.KindVLESS:
		return o.withXrayMux(o.xrayOutboundVless(n.Vless), n)
	case link.KindTrojan:
		return o.xrayOutboundTrojan(n.Trojan)
	case link.KindVMess:
		return o.withXrayMux(o.xrayOutboundVmess(n.Vmess), n)
	case link.KindSS:
		return xrayOutboundShadowsocks(n.SS)
	case link.KindSOCKS, link.KindHTTP:
		return o.xrayOutboundProxy(n.Proxy)
	case link.KindHysteria2:
		return xrayOutboundHysteria2(n.Hysteria2)
	case link.KindJSON:
		return link.JSONOutboundFor(n.JSON, "xray")
	}
	return nil
}

// xrayOutboundProxy builds the xray outbound. Both protocols take the same
// shape: one server, one optional account.
func (o *Options) xrayOutboundProxy(p *link.ProxyParams) map[string]interface{} {
	settings := map[string]interface{}{"address": p.Host, "port": p.Port}
	if p.User != "" || p.Password != "" {
		settings["user"], settings["pass"] = p.User, p.Password
	}
	proto := "socks"
	if p.Kind == link.KindHTTP {
		proto = "http"
	}
	out := map[string]interface{}{
		"protocol": proto,
		"settings": settings,
		"tag":      "proxy",
	}
	if p.TLS {
		// No allowInsecure: xray 26 refuses it, and a proxy that asks for it
		// runs on sing-box (EngineForNode). The handshake has the browser shape
		// from Settings, as every other TLS configuration does.
		tls := map[string]interface{}{"fingerprint": o.Fingerprint}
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

// xrayOutboundHysteria2 is Hysteria2 for a link that pins the server's
// certificate; nil without a pin, when sing-box runs it. The pin is the reason
// it is here at all: sing-box can pin a public key only, so the SHA-256 of a
// certificate was read from the link and checked by nobody — together with
// insecure=1, which such links usually carry for the pin to stand in for,
// any server was accepted. With a pin xray accepts exactly that certificate, and
// insecure= says nothing more.
func xrayOutboundHysteria2(p *link.Hysteria2Params) map[string]interface{} {
	if p == nil || p.PinSHA256 == "" {
		return nil
	}
	alpn := link.SplitALPN(p.ALPN)
	if len(alpn) == 0 {
		alpn = []string{"h3"}
	}
	tls := map[string]interface{}{
		"serverName":           link.FirstNonEmpty(p.SNI, p.Host),
		"alpn":                 alpn,
		"pinnedPeerCertSha256": p.PinSHA256,
	}
	if p.ECH != "" {
		tls["echConfigList"] = p.ECH
	}
	stream := map[string]interface{}{
		"network":          "hysteria",
		"hysteriaSettings": map[string]interface{}{"version": 2, "auth": p.Password},
		"security":         "tls",
		"tlsSettings":      tls,
	}
	// Obfuscation and port hopping are masks over the packets in xray, applied
	// from the last to the first: hopping goes after the obfuscation.
	var masks []interface{}
	if p.ObfsType != "" {
		typ, set := p.ObfsType, map[string]interface{}{"password": p.ObfsPassword}
		if strings.EqualFold(typ, "gecko") {
			// Salamander with the long packets split; the sizes are Hysteria's own.
			typ, set["packetSize"] = "salamander", "512-1200"
		}
		masks = append(masks, map[string]interface{}{"type": typ, "settings": set})
	}
	if hops := portRanges(p.Ports); len(hops) > 0 {
		ports := make([]string, 0, len(hops))
		for _, r := range hops {
			ports = append(ports, fmt.Sprintf("%d-%d", r[0], r[1]))
		}
		masks = append(masks, map[string]interface{}{"type": "udphop", "settings": map[string]interface{}{
			"mode": "intervalremote", "interval": hysteriaHopSeconds, "remotePorts": strings.Join(ports, ","),
		}})
	}
	finalmask := map[string]interface{}{}
	if len(masks) > 0 {
		finalmask["udp"] = masks
	}
	quic := map[string]interface{}{}
	if p.UpMbps > 0 {
		quic["brutalUp"] = fmt.Sprintf("%d mbps", p.UpMbps)
	}
	if p.DownMbps > 0 {
		quic["brutalDown"] = fmt.Sprintf("%d mbps", p.DownMbps)
	}
	if len(quic) > 0 {
		finalmask["quicParams"] = quic
	}
	if len(finalmask) > 0 {
		stream["finalmask"] = finalmask
	}
	return map[string]interface{}{
		"tag":            "proxy",
		"protocol":       "hysteria",
		"settings":       map[string]interface{}{"version": 2, "address": p.Host, "port": p.Port},
		"streamSettings": stream,
	}
}

// hysteriaHopSeconds is how long a port is kept when hopping: Hysteria's own
// default, and sing-box's.
const hysteriaHopSeconds = "30"
