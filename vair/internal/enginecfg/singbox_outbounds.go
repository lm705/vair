package enginecfg

import (
	"fmt"
	"net/url"
	"strconv"
	"strings"

	"vair/internal/link"
)

// sing-box outbounds and endpoints, one per protocol.

// singboxOutboundAnyTLS builds the sing-box "anytls" outbound. TLS is not
// optional for it. The idle-session settings keep sing-box's defaults.
func (o *Options) singboxOutboundAnyTLS(p *link.AnyTLSParams) map[string]interface{} {
	if p == nil {
		return nil
	}
	tls := map[string]interface{}{"enabled": true}
	if sni := link.FirstNonEmpty(p.SNI, p.Host); sni != "" {
		tls["server_name"] = sni
	}
	if p.Insecure {
		tls["insecure"] = true
	}
	if a := link.SplitALPN(p.ALPN); len(a) > 0 {
		tls["alpn"] = a
	}
	// A browser's ClientHello, as for every other TLS configuration here: the
	// link's fingerprint when sing-box knows it, otherwise the one in Settings.
	fp := strings.ToLower(p.Fingerprint)
	if !singboxFingerprints[fp] {
		fp = o.Fingerprint
	}
	tls["utls"] = map[string]interface{}{"enabled": true, "fingerprint": fp}
	return map[string]interface{}{
		"type":        "anytls",
		"tag":         "proxy",
		"server":      p.Host,
		"server_port": p.Port,
		"password":    p.Password,
		"tls":         tls,
	}
}

func singboxOutboundHysteria(p *link.HysteriaParams) map[string]interface{} {
	if p == nil || p.Protocol != "udp" {
		return nil
	}
	alpn := link.SplitALPN(p.ALPN)
	if len(alpn) == 0 {
		alpn = []string{"hysteria"} // v1's own default
	}
	// No uTLS: the handshake is QUIC's own, as for Hysteria2.
	tls := map[string]interface{}{"enabled": true, "alpn": alpn}
	if sni := link.FirstNonEmpty(p.SNI, p.Host); sni != "" {
		tls["server_name"] = sni
	}
	if p.Insecure {
		tls["insecure"] = true
	}
	out := map[string]interface{}{
		"type":        "hysteria",
		"tag":         "proxy",
		"server":      p.Host,
		"server_port": p.Port,
		"up_mbps":     p.UpMbps,
		"down_mbps":   p.DownMbps,
		"tls":         tls,
	}
	if p.Auth != "" {
		out["auth_str"] = p.Auth
	}
	if p.Obfs != "" {
		out["obfs"] = p.Obfs
	}
	if ports := singboxServerPorts(p.Ports); len(ports) > 0 {
		out["server_ports"] = ports
	}
	return out
}

// singboxServerPorts turns a port-hopping list as links write it
// ("20000-30000,443") into sing-box's server_ports (["20000:30000",
// "443:443"] — sing-box takes ranges only). Nil for nothing usable; an entry
// that is not a port or a range of ports is left out.
func singboxServerPorts(spec string) []string {
	var out []string
	for _, r := range portRanges(spec) {
		out = append(out, fmt.Sprintf("%d:%d", r[0], r[1]))
	}
	return out
}

// portRanges reads a list of ports and ranges ("20000-30000,443"); a part that
// is neither is left out.
func portRanges(spec string) [][2]int {
	var out [][2]int
	for _, part := range strings.Split(spec, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		lo, hi, ok := strings.Cut(strings.ReplaceAll(part, ":", "-"), "-")
		if !ok {
			hi = lo
		}
		a, errA := strconv.Atoi(strings.TrimSpace(lo))
		b, errB := strconv.Atoi(strings.TrimSpace(hi))
		if errA != nil || errB != nil || a < 1 || b > 65535 || a > b {
			continue
		}
		out = append(out, [2]int{a, b})
	}
	return out
}

// shadowTLSTag is the companion outbound's tag.
const shadowTLSTag = "proxy-shadowtls"

// singboxShadowTLSOutbound is the outbound the Shadowsocks one dials through:
// the TLS handshake with the camouflage site, to the server's own address.
func (o *Options) singboxShadowTLSOutbound(p *link.SSParams, st link.ShadowTLSOpts) map[string]interface{} {
	fp := st.Fingerprint
	if !singboxFingerprints[fp] {
		fp = o.Fingerprint
	}
	tls := map[string]interface{}{
		"enabled": true,
		"utls":    map[string]interface{}{"enabled": true, "fingerprint": fp},
	}
	if st.Host != "" {
		tls["server_name"] = st.Host
	}
	return map[string]interface{}{
		"type":        "shadowtls",
		"tag":         shadowTLSTag,
		"server":      p.Host,
		"server_port": p.Port,
		"version":     st.Version,
		"password":    st.Password,
		"tls":         tls,
	}
}

// singboxCompanions are the outbounds a node's own outbound dials through and
// that have to be in the config beside it — a Shadowsocks node behind
// ShadowTLS has one. Nil for every other node.
func (o *Options) singboxCompanions(n *link.Node) []interface{} {
	if n == nil || n.Kind != link.KindSS || n.SS == nil || !link.IsShadowTLSPlugin(n.SS.PluginName) {
		return nil
	}
	st, ok := link.ParseShadowTLSOpts(n.SS.PluginOpts)
	if !ok {
		return nil
	}
	return []interface{}{o.singboxShadowTLSOutbound(n.SS, st)}
}

// singboxEndpointWireGuard renders the endpoint sing-box expects.
//
// An endpoint rather than an outbound because that is what sing-box calls a
// thing that owns an interface; the tag is the same "proxy" every other egress
// here uses, so the routing rules do not need to know the difference.
func singboxEndpointWireGuard(p *link.WireGuardParams) map[string]interface{} {
	if p == nil {
		return nil
	}
	peer := map[string]interface{}{
		"address":     p.Host,
		"port":        p.Port,
		"public_key":  p.PublicKey,
		"allowed_ips": []string{"0.0.0.0/0", "::/0"},
	}
	if p.PreShared != "" {
		peer["pre_shared_key"] = p.PreShared
	}
	if len(p.Reserved) == 3 {
		peer["reserved"] = p.Reserved
	}
	if p.KeepAlive > 0 {
		peer["persistent_keepalive_interval"] = p.KeepAlive
	}
	ep := map[string]interface{}{
		"type":        "wireguard",
		"tag":         "proxy",
		"address":     p.Addresses,
		"private_key": p.PrivateKey,
		"peers":       []interface{}{peer},
		// Bind the tunnel's own sockets explicitly.
		//
		// Without this, sing-box applies the auto-detected default interface to
		// them, and on Windows that fails the moment the default adapter has IPv6
		// switched off — a common enough setting, and the one on the machine this
		// was found on:
		//
		//	unable to update bind: listen udp6 [::]: An invalid argument was supplied
		//
		// after which the handshake never leaves and the tunnel is up and silent.
		// Naming both families keeps IPv6 peers reachable; measured working on
		// Windows (where it is the difference between a tunnel and nothing) and on
		// Linux (where it changes nothing).
		"inet4_bind_address": "0.0.0.0",
		"inet6_bind_address": "::",
	}
	if p.MTU > 0 {
		ep["mtu"] = p.MTU
	}
	return ep
}

// singboxOutboundProxy is the same for sing-box, which the TUN path needs.
func (o *Options) singboxOutboundProxy(p *link.ProxyParams, tag string) map[string]interface{} {
	typ := "socks"
	if p.Kind == link.KindHTTP {
		typ = "http"
	}
	// sing-box's socks outbound has no TLS (its http one has): a SOCKS5 proxy
	// behind TLS is xray's alone, and sing-box refuses the config outright
	// ("outbounds[0].tls: unknown field").
	if p.TLS && typ == "socks" {
		return nil
	}
	out := map[string]interface{}{
		"type":        typ,
		"tag":         tag,
		"server":      p.Host,
		"server_port": p.Port,
	}
	if p.User != "" {
		out["username"] = p.User
	}
	if p.Password != "" {
		out["password"] = p.Password
	}
	if p.TLS {
		tls := map[string]interface{}{"enabled": true, "insecure": p.AllowInsecure,
			"utls": map[string]interface{}{"enabled": true, "fingerprint": o.Fingerprint}}
		if p.SNI != "" {
			tls["server_name"] = p.SNI
		} else {
			tls["server_name"] = p.Host
		}
		out["tls"] = tls
	}
	return out
}

// singboxOutbound dispatches to the per-protocol sing-box outbound
// builder. Returns nil for any kind sing-box doesn't own — callers gate on
// EngineForNode.
func (o *Options) singboxOutbound(n *link.Node) map[string]interface{} {
	if n == nil {
		return nil
	}
	switch n.Kind {
	case link.KindHysteria2:
		return singboxOutboundHysteria2(n.Hysteria2)
	case link.KindTUIC:
		return singboxOutboundTUIC(n.TUIC)
	case link.KindAnyTLS:
		return o.singboxOutboundAnyTLS(n.AnyTLS)
	case link.KindHysteria:
		return singboxOutboundHysteria(n.Hysteria)
	case link.KindSS:
		return singboxOutboundShadowsocks(n.SS)
	case link.KindVLESS:
		return o.singboxOutboundVless(n.Vless)
	case link.KindTrojan:
		return o.singboxOutboundTrojan(n.Trojan)
	case link.KindVMess:
		return o.singboxOutboundVmess(n.Vmess)
	case link.KindSOCKS, link.KindHTTP:
		return o.singboxOutboundProxy(n.Proxy, "proxy")
	case link.KindJSON:
		return link.JSONOutboundFor(n.JSON, "singbox")
	}
	return nil
}

// singboxEndpoint returns the top-level endpoints entry for a protocol
// that owns an interface rather than dialling out. Nil for everything else, so
// a caller can ask both questions and use whichever answers.
func singboxEndpoint(n *link.Node) map[string]interface{} {
	if n == nil || n.Kind != link.KindWireGuard {
		return nil
	}
	return singboxEndpointWireGuard(n.WireGuard)
}

// singboxOutboundHysteria2 builds the sing-box "hysteria2" outbound. The
// obfs block is only emitted when an obfs type is present — sing-box
// rejects an obfs object with an empty "type". ALPN defaults to ["h3"]:
// Hysteria2 rides HTTP/3, and an empty alpn lets some servers negotiate
// the wrong protocol and silently fail the handshake. tls.server_name
// prefers the explicit SNI and falls back to the (pre-resolution) host.
//
// Nil for a link with a certificate pin, which sing-box cannot check: xray
// runs it (xrayOutboundHysteria2), and nothing may quietly run it here.
func singboxOutboundHysteria2(p *link.Hysteria2Params) map[string]interface{} {
	if p == nil || p.PinSHA256 != "" {
		return nil
	}
	alpn := link.SplitALPN(p.ALPN)
	if len(alpn) == 0 {
		alpn = []string{"h3"}
	}
	tls := map[string]interface{}{
		"enabled":  true,
		"insecure": p.Insecure,
		"alpn":     alpn,
	}
	if sni := link.FirstNonEmpty(p.SNI, p.Host); sni != "" {
		tls["server_name"] = sni
	}
	if p.ECH != "" {
		tls["ech"] = map[string]interface{}{"enabled": true,
			"config": []string{"-----BEGIN ECH CONFIGS-----", p.ECH, "-----END ECH CONFIGS-----"}}
	}
	out := map[string]interface{}{
		"type":        "hysteria2",
		"tag":         "proxy",
		"server":      p.Host,
		"server_port": p.Port,
		"password":    p.Password,
		"tls":         tls,
	}
	if p.ObfsType != "" {
		out["obfs"] = map[string]interface{}{
			"type":     p.ObfsType,
			"password": p.ObfsPassword,
		}
	}
	// Port hopping (mport=): read from links and offered in the form for a
	// long time, and never handed to the engine until now.
	if ports := singboxServerPorts(p.Ports); len(ports) > 0 {
		out["server_ports"] = ports
	}
	// With a speed given Hysteria2 sends at that rate (Brutal); without, it
	// finds the rate itself (BBR).
	if p.UpMbps > 0 {
		out["up_mbps"] = p.UpMbps
	}
	if p.DownMbps > 0 {
		out["down_mbps"] = p.DownMbps
	}
	return out
}

// singboxOutboundTUIC builds the sing-box "tuic" outbound. sing-box REQUIRES
// a non-empty tls.alpn for TUIC (it rejects the config otherwise), so an
// absent URL alpn= defaults to ["h3"]. congestion_control / udp_relay_mode
// are only emitted when present — passing empty strings would override
// sing-box's sensible defaults (cubic / native) with invalid values.
// tls.server_name prefers the explicit SNI, falling back to the
// (pre-resolution) host so the cert still validates after host→IP swap.
func singboxOutboundTUIC(p *link.TuicParams) map[string]interface{} {
	if p == nil {
		return nil
	}
	alpn := link.SplitALPN(p.ALPN)
	if len(alpn) == 0 {
		alpn = []string{"h3"}
	}
	tls := map[string]interface{}{
		"enabled":  true,
		"insecure": p.Insecure,
		"alpn":     alpn,
	}
	if sni := link.FirstNonEmpty(p.SNI, p.Host); sni != "" {
		tls["server_name"] = sni
	}
	out := map[string]interface{}{
		"type":        "tuic",
		"tag":         "proxy",
		"server":      p.Host,
		"server_port": p.Port,
		"uuid":        p.UUID,
		"password":    p.Password,
		"tls":         tls,
	}
	if p.CongestionControl != "" {
		out["congestion_control"] = p.CongestionControl
	}
	if p.UDPRelayMode != "" {
		out["udp_relay_mode"] = p.UDPRelayMode
	}
	return out
}

// ssPluginSupportedBySingbox reports whether sing-box can run this SS plugin
// natively (no external binary). sing-box ships obfs-local (simple-obfs) and
// v2ray-plugin, and has ShadowTLS as an outbound of its own (shadowtls.go).
// Anything else (kcptun, restls, gost-plugin, …) still needs a runner we
// don't bundle, so it stays flagged unsupported.
func ssPluginSupportedBySingbox(name string) bool {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "v2ray-plugin", "obfs-local", "simple-obfs", "shadow-tls":
		return true
	}
	return false
}

// singboxPluginName maps a SIP003 plugin name to the spelling sing-box
// expects. The simple-obfs plugin is "obfs-local" in sing-box.
func singboxPluginName(name string) string {
	n := strings.ToLower(strings.TrimSpace(name))
	if n == "simple-obfs" {
		return "obfs-local"
	}
	return n
}

// singboxSSMethod is the sing-box spelling of a Shadowsocks cipher, or "" when
// sing-box does not implement it. sing-box runs the ciphers xray dropped (the
// stream ciphers, aes-192-gcm, none), but knows the AEAD ones only by their
// -ietf- names and none of the aead_* aliases.
func singboxSSMethod(m string) string {
	m = strings.ToLower(strings.TrimSpace(m))
	switch m {
	case "chacha20-poly1305", "aead_chacha20_poly1305":
		return "chacha20-ietf-poly1305"
	case "xchacha20-poly1305", "aead_xchacha20_poly1305":
		return "xchacha20-ietf-poly1305"
	case "aead_aes_128_gcm":
		return "aes-128-gcm"
	case "aead_aes_256_gcm":
		return "aes-256-gcm"
	case "plain":
		return "none"
	case "none", "aes-128-gcm", "aes-192-gcm", "aes-256-gcm",
		"chacha20-ietf-poly1305", "xchacha20-ietf-poly1305",
		"2022-blake3-aes-128-gcm", "2022-blake3-aes-256-gcm", "2022-blake3-chacha20-poly1305",
		"aes-128-ctr", "aes-192-ctr", "aes-256-ctr",
		"aes-128-cfb", "aes-192-cfb", "aes-256-cfb",
		"rc4-md5", "chacha20-ietf", "xchacha20":
		return m
	}
	return ""
}

// singboxOutboundShadowsocks builds the sing-box "shadowsocks" outbound: for a
// node with a plugin sing-box runs, and for a cipher xray no longer has.
// plugin_opts is passed through verbatim (the SIP003 "opt=val;opt2=val2"
// string sing-box also expects). nil when sing-box cannot carry the node.
func singboxOutboundShadowsocks(p *link.SSParams) map[string]interface{} {
	if p == nil {
		return nil
	}
	method := singboxSSMethod(p.Method)
	if method == "" {
		return nil
	}
	if p.PluginName != "" && !ssPluginSupportedBySingbox(p.PluginName) {
		return nil
	}
	out := map[string]interface{}{
		"type":        "shadowsocks",
		"tag":         "proxy",
		"server":      p.Host,
		"server_port": p.Port,
		"method":      method,
		"password":    p.Password,
	}
	// ShadowTLS is not a plugin to sing-box but an outbound of its own, which
	// this one dials through (singboxCompanions puts it in the config).
	if link.IsShadowTLSPlugin(p.PluginName) {
		if _, ok := link.ParseShadowTLSOpts(p.PluginOpts); !ok {
			return nil
		}
		out["detour"] = shadowTLSTag
		return out
	}
	if p.PluginName != "" {
		out["plugin"] = singboxPluginName(p.PluginName)
		if p.PluginOpts != "" {
			out["plugin_opts"] = p.PluginOpts
		}
	}
	return out
}

// ── sing-box outbounds for the TCP family ────────────────────────────────────
//
// These began as the chain path only — a chain that ends in WireGuard has to be
// carried by one engine, and only sing-box carries the WireGuard hop. Since
// xray 26 they also carry what xray refuses and sing-box still runs: a link that
// turns the certificate check off (EngineForNode), VLESS and Trojan without TLS
// to a public address, the HTTP/2 and QUIC transports (plaintext.go). Everything
// else keeps running on xray, where the years of REALITY/xtls behaviour this
// program depends on already live.
//
// singboxCarriesStream decides what sing-box can carry; for anything else the
// builders return nil, and the caller keeps the node on xray or says why
// nothing runs it — a better answer than a tunnel that builds and fails.

// singboxFingerprints are the uTLS fingerprints sing-box accepts. A link's fp=
// outside the set (an xray-only "HelloChrome_120", "unsafe", "randomizednoalpn"
// — all seen in feeds) stops sing-box with "unknown uTLS fingerprint"; such a
// link gets the one from Settings instead.
var singboxFingerprints = map[string]bool{
	"chrome": true, "firefox": true, "edge": true, "safari": true, "360": true,
	"qq": true, "ios": true, "android": true, "random": true, "randomized": true,
}

// singboxCarriesStream reports whether sing-box can make the connection a link
// describes. What it has no equivalent for keeps the node on xray:
//   - xray's own transports, xhttp and mKCP (so a VLESS mKCP link without TLS
//     to a public address runs nowhere now);
//   - the tcp "http" disguise over TLS: sing-box's HTTP transport, which stands
//     in for the disguise without TLS, turns into HTTP/2 with it;
//   - QUIC without TLS, which sing-box's QUIC transport cannot be;
//   - REALITY without its public key (there is no REALITY handshake to make,
//     and what would go out instead is plain TLS to the camouflage name) or
//     with the post-quantum check (pqv=);
//   - what only xray reads from a link: a finalmask that changes what the
//     server sees, ECH, the gRPC :authority, the certificate pin and the name
//     to check it against (sing-box pins public keys, not certificates).
func singboxCarriesStream(sp *link.StreamParams) bool {
	if sp == nil {
		return false
	}
	network := sp.TransportName()
	switch network {
	case "tcp", "ws", "grpc", "h2", "httpupgrade", "quic":
	default:
		return false
	}
	switch sp.Security {
	case "none", "tls":
	case "reality":
		if sp.PublicKey == "" || sp.Mldsa65Verify != "" {
			return false
		}
	default:
		return false
	}
	if network == "quic" && sp.Security != "tls" {
		return false
	}
	if network == "tcp" && sp.HeaderType != "" && sp.HeaderType != "none" {
		if sp.HeaderType != "http" || sp.Security != "none" {
			return false
		}
	}
	if sp.FinalMask != "" && !finalMaskClientOnly(sp.FinalMask) {
		return false
	}
	return sp.ECH == "" && sp.Authority == "" && sp.PinnedCertSHA256 == "" && sp.VerifyCertName == ""
}

// finalMaskClientOnly reports whether a link's finalmask (fm=) only does what
// the server never sees: fragmenting the first TCP packets, and UDP noise sent
// ahead of the real datagrams — evasion on the client's side of the wire.
// sing-box can run such a link without it and still speak to the server. A
// mask that changes what the server reads (header-custom, salamander,
// mkcp-legacy, …) keeps the node on xray.
func finalMaskClientOnly(fm string) bool {
	m := link.JSONObject(fm)
	if m == nil {
		return false
	}
	allowed := map[string]string{"tcp": "fragment", "udp": "noise"}
	for k, v := range m {
		want, ok := allowed[k]
		if !ok {
			return false // quicParams, or something newer
		}
		list, ok := v.([]interface{})
		if !ok {
			return false
		}
		for _, item := range list {
			mask, ok := item.(map[string]interface{})
			if !ok {
				return false
			}
			if t, _ := mask["type"].(string); !strings.EqualFold(t, want) {
				return false
			}
		}
	}
	return true
}

// fragmentsTLSHello reports whether a finalmask splits the TLS ClientHello.
func fragmentsTLSHello(fm string) bool {
	list, _ := link.JSONObject(fm)["tcp"].([]interface{})
	for _, item := range list {
		mask, _ := item.(map[string]interface{})
		if t, _ := mask["type"].(string); !strings.EqualFold(t, "fragment") {
			continue
		}
		settings, _ := mask["settings"].(map[string]interface{})
		if p, _ := settings["packets"].(string); strings.EqualFold(p, "tlshello") {
			return true
		}
	}
	return false
}

// singboxTLS builds the tls block shared by the TCP-family outbounds; nil for
// a stream without TLS. host is the server's address, the last name to
// present when the link gives none.
func (o *Options) singboxTLS(sp *link.StreamParams, host string) map[string]interface{} {
	if sp.Security != "tls" && sp.Security != "reality" {
		return nil
	}
	tls := map[string]interface{}{"enabled": true}
	if s := link.FirstNonEmpty(sp.TLSServerName(), host); s != "" {
		tls["server_name"] = s
	}
	if sp.AllowInsecure && sp.Security == "tls" {
		tls["insecure"] = true
	}
	// WebSocket and HTTPUpgrade must not negotiate h2: an alpn=h2,http/1.1 from
	// the link lets the server pick h2, and the upgrade then dies with EOF.
	// Without an alpn sing-box asks for http/1.1 itself, as xray does.
	if n := sp.TransportName(); n != "ws" && n != "httpupgrade" {
		if a := link.SplitALPN(sp.ALPN); len(a) > 0 {
			tls["alpn"] = a
		}
	}
	// A fingerprint means uTLS: the ClientHello is shaped like a browser's. That
	// is the whole point of these configurations, so it is not optional here —
	// and REALITY without uTLS is refused by sing-box and by the servers.
	// Without a usable fp= of its own, the one in Settings — as on xray. Not
	// over QUIC, whose handshake is QUIC's own: sing-box refuses to dial with
	// uTLS there ("unsupported usage for uTLS"), after a config check that
	// passes.
	if sp.TransportName() != "quic" {
		fp := strings.ToLower(strings.TrimSpace(sp.Fingerprint))
		if !singboxFingerprints[fp] {
			fp = o.Fingerprint
		}
		tls["utls"] = map[string]interface{}{"enabled": true, "fingerprint": fp}
	}
	// A link whose finalmask fragments the ClientHello asks for exactly what
	// sing-box's own "fragment" does (finalMaskClientOnly let it through).
	if sp.Security == "tls" && fragmentsTLSHello(sp.FinalMask) {
		tls["fragment"] = true
	}
	if sp.Security == "reality" {
		reality := map[string]interface{}{"enabled": true, "public_key": sp.PublicKey}
		if sp.ShortID != "" {
			reality["short_id"] = sp.ShortID
		}
		tls["reality"] = reality
	}
	return tls
}

// singboxTransport maps the link's transport to sing-box's transport block:
// nil for plain TCP, which sing-box expresses by having no transport at all.
// Only for a stream singboxCarriesStream accepts.
func singboxTransport(sp *link.StreamParams) map[string]interface{} {
	switch sp.TransportName() {
	case "tcp":
		if sp.HeaderType == "http" {
			// xray's tcp "http" disguise: one fake HTTP/1.1 request ahead of the
			// stream, one fake "200" response ahead of the answer. sing-box's
			// HTTP transport without TLS writes and reads exactly that (GET, as
			// xray's default request).
			t := map[string]interface{}{"type": "http", "method": "GET", "path": link.FirstNonEmpty(sp.Path, "/")}
			if hosts := link.SplitALPN(sp.Host2); len(hosts) > 0 {
				t["host"] = hosts
			}
			return t
		}
		return nil
	case "ws":
		t := map[string]interface{}{"type": "ws"}
		path, ed := splitEarlyData(sp.Path)
		if path != "" {
			t["path"] = path
		}
		if ed > 0 {
			// xray reads "?ed=N" off the path and sends the first N bytes in the
			// Sec-WebSocket-Protocol header; sing-box needs it said explicitly,
			// and would otherwise send "?ed=2048" to the server as the path.
			t["max_early_data"] = ed
			t["early_data_header_name"] = "Sec-WebSocket-Protocol"
		}
		if sp.Host2 != "" {
			t["headers"] = map[string]interface{}{"Host": sp.Host2}
		}
		return t
	case "grpc":
		t := map[string]interface{}{"type": "grpc"}
		if sp.ServiceName != "" {
			t["service_name"] = sp.ServiceName
		}
		return t
	case "h2":
		t := map[string]interface{}{"type": "http"}
		if sp.Path != "" {
			t["path"] = sp.Path
		}
		if hosts := link.SplitALPN(sp.Host2); len(hosts) > 0 {
			t["host"] = hosts
		}
		return t
	case "httpupgrade":
		t := map[string]interface{}{"type": "httpupgrade"}
		// "?ed=N" is xray's early data here too, and sing-box has none for this
		// transport: it would send it to the server as part of the path.
		if path, _ := splitEarlyData(sp.Path); path != "" {
			t["path"] = path
		}
		if sp.Host2 != "" {
			t["host"] = sp.Host2
		}
		return t
	case "quic":
		return map[string]interface{}{"type": "quic"}
	}
	return nil
}

// splitEarlyData takes the "ed=N" early-data size off a WebSocket path
// ("/?ed=2048" → "/", 2048). Other query parameters stay in the path.
func splitEarlyData(path string) (string, int) {
	i := strings.IndexByte(path, '?')
	if i < 0 {
		return path, 0
	}
	q, err := url.ParseQuery(path[i+1:])
	if err != nil {
		return path, 0
	}
	ed, err := strconv.Atoi(q.Get("ed"))
	if err != nil || ed <= 0 {
		return path, 0
	}
	q.Del("ed")
	base := path[:i]
	if rest := q.Encode(); rest != "" {
		base += "?" + rest
	}
	return base, ed
}

// singboxVlessFlow is the sing-box spelling of a VLESS flow, ok=false for one
// sing-box has not got. xtls-rprx-vision-udp443 is vision with UDP/443 let
// through, which xray reads and sing-box does not; the legacy XTLS flows
// (xtls-rprx-direct, -origin, -splice) exist nowhere any more.
func singboxVlessFlow(flow string) (string, bool) {
	switch strings.ToLower(strings.TrimSpace(flow)) {
	case "":
		return "", true
	case "xtls-rprx-vision", "xtls-rprx-vision-udp443":
		return "xtls-rprx-vision", true
	}
	return "", false
}

func (o *Options) singboxOutboundVless(p *link.VlessParams) map[string]interface{} {
	// VLESS Encryption is xray's alone.
	if p == nil || p.HasEncryption() || !singboxCarriesStream(&p.StreamParams) {
		return nil
	}
	flow, ok := singboxVlessFlow(p.Flow)
	if !ok {
		return nil
	}
	out := map[string]interface{}{
		"type":        "vless",
		"tag":         "proxy",
		"server":      p.Host,
		"server_port": p.Port,
		"uuid":        p.UUID,
	}
	if flow != "" {
		out["flow"] = flow
	}
	if tls := o.singboxTLS(&p.StreamParams, p.Host); tls != nil {
		out["tls"] = tls
	}
	if tr := singboxTransport(&p.StreamParams); tr != nil {
		out["transport"] = tr
	}
	return out
}

// singboxOutboundTrojan: a Trojan link's security is TLS unless it says
// otherwise (parseTrojan), and one that says "none" is plaintext Trojan — what
// xray refuses to a public address and sing-box is here to carry.
func (o *Options) singboxOutboundTrojan(p *link.TrojanParams) map[string]interface{} {
	if p == nil || !singboxCarriesStream(&p.StreamParams) {
		return nil
	}
	out := map[string]interface{}{
		"type":        "trojan",
		"tag":         "proxy",
		"server":      p.Host,
		"server_port": p.Port,
		"password":    p.Password,
	}
	if tls := o.singboxTLS(&p.StreamParams, p.Host); tls != nil {
		out["tls"] = tls
	}
	if tr := singboxTransport(&p.StreamParams); tr != nil {
		out["transport"] = tr
	}
	return out
}

func (o *Options) singboxOutboundVmess(p *link.VmessParams) map[string]interface{} {
	if p == nil || !singboxCarriesStream(&p.StreamParams) {
		return nil
	}
	out := map[string]interface{}{
		"type":        "vmess",
		"tag":         "proxy",
		"server":      p.Host,
		"server_port": p.Port,
		"uuid":        p.UUID,
		"alter_id":    p.AlterID,
	}
	// xray takes a cipher it does not know for "auto"; sing-box stops on it.
	switch p.Scy {
	case "auto", "none", "zero", "aes-128-gcm", "chacha20-poly1305", "aes-128-cfb":
		out["security"] = p.Scy
	}
	if tls := o.singboxTLS(&p.StreamParams, p.Host); tls != nil {
		out["tls"] = tls
	}
	if tr := singboxTransport(&p.StreamParams); tr != nil {
		out["transport"] = tr
	}
	return out
}
