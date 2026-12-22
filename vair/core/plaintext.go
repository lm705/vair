package core

import (
	"net"
	"strings"

	"vair/internal/link"
)

// Configurations xray will not start.
//
// xray 26 refuses a share link's configuration for several reasons, each with a
// line about its own config parser: a VLESS outbound with neither TLS/REALITY
// nor VLESS Encryption, and a Trojan outbound without TLS, when the server's
// address is public ("vless without TLS or other encryption is prohibited
// unless the server address is a private IP or domain"); the HTTP/2 and QUIC
// transports, which were removed; legacy XTLS; and the Shadowsocks ciphers it
// dropped. Such links are common in public lists. sing-box still runs most of
// them, so they go to sing-box (engineForNode), as the configurations that
// switch the certificate check off already do. Where sing-box cannot carry the
// link either (xhttp or mKCP without TLS, h2 with a pinned certificate, a
// cipher neither engine has), nothing can run it, and nodeUnsupportedReason
// says so instead of xray's parser.

// xrayRefusal returns why xray will not start a node as its link describes it
// — the reason to show when sing-box cannot run it either, a fixed phrase the
// window translates — or "" when xray runs it.
func xrayRefusal(n *link.Node) string {
	if n == nil {
		return ""
	}
	if n.Kind == link.KindSS && n.SS != nil {
		if n.SS.PluginName != "" {
			if ssPluginSupportedBySingbox(n.SS.PluginName) {
				return ssCipherUnsupported // the plugin runs on sing-box; the cipher did not
			}
			return "" // nodeUnsupportedReason names the plugin
		}
		if !xraySSMethods[strings.ToLower(n.SS.Method)] {
			return ssCipherUnsupported
		}
		return ""
	}
	sp := n.Stream()
	if sp == nil {
		return ""
	}
	switch sp.TransportName() {
	case "h2", "quic":
		return transportRemoved
	}
	if sp.Security == "xtls" {
		return xtlsRemoved
	}
	if xrayRefusesPlaintext(n) {
		return plaintextUnsupported
	}
	return ""
}

// xrayRefusesPlaintext reports whether xray refuses the node for carrying its
// traffic unencrypted to a public address.
func xrayRefusesPlaintext(n *link.Node) bool {
	if n == nil {
		return false
	}
	switch n.Kind {
	case link.KindVLESS:
		p := n.Vless
		return p != nil && !streamEncrypted(p.Security) && !p.HasEncryption() && publicAddress(p.Host)
	case link.KindTrojan:
		p := n.Trojan
		return p != nil && !streamEncrypted(p.Security) && publicAddress(p.Host)
	}
	return false
}

// streamEncrypted: the stream securities xray counts as encryption.
func streamEncrypted(security string) bool {
	switch strings.ToLower(strings.TrimSpace(security)) {
	case "tls", "reality":
		return true
	}
	return false
}

// publicAddress mirrors what xray lets through: a private, loopback or
// link-local IP is not public. Every name counts as public except localhost —
// xray also allows names on its private-domain list, but a link that only
// looks public here costs nothing: sing-box runs it either way.
func publicAddress(host string) bool {
	h := strings.TrimSuffix(strings.ToLower(strings.Trim(strings.TrimSpace(host), "[]")), ".")
	if h == "" {
		return true
	}
	if ip := net.ParseIP(h); ip != nil {
		return !ip.IsPrivate() && !ip.IsLoopback() && !ip.IsLinkLocalUnicast()
	}
	return h != "localhost" && !strings.HasSuffix(h, ".localhost")
}

// xraySSMethods are the Shadowsocks ciphers xray 26 still implements. The
// stream ciphers (aes-*-cfb, aes-*-ctr, rc4-md5, chacha20-ietf, xchacha20),
// aes-192-gcm and none/plain are not among them; sing-box runs those
// (singboxSSMethod).
var xraySSMethods = map[string]bool{
	"aes-128-gcm": true, "aes-256-gcm": true,
	"chacha20-poly1305": true, "chacha20-ietf-poly1305": true,
	"xchacha20-poly1305": true, "xchacha20-ietf-poly1305": true,
	"aead_aes_128_gcm": true, "aead_aes_256_gcm": true,
	"aead_chacha20_poly1305": true, "aead_xchacha20_poly1305": true,
	"2022-blake3-aes-128-gcm": true, "2022-blake3-aes-256-gcm": true,
	"2022-blake3-chacha20-poly1305": true,
}

// The reasons a link no engine here can run is refused. Fixed phrases: the
// window translates them (reasons.ts).
const (
	plaintextUnsupported = "xray no longer connects to a public address without TLS, and sing-box does not run this transport"
	transportRemoved     = "xray no longer has the HTTP/2 and QUIC transports, and sing-box cannot run this configuration"
	xtlsRemoved          = "legacy XTLS (security=xtls) is no longer supported by xray or sing-box"
	ssCipherUnsupported  = "neither xray nor sing-box supports this Shadowsocks cipher"
)
