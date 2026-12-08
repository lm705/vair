package core

import (
	"strconv"
	"strings"
)

// ShadowTLS — a Shadowsocks server behind a real TLS handshake with someone
// else's site: the connection opens as TLS to that site, and the Shadowsocks
// stream follows inside it. In links and Clash it is a Shadowsocks plugin,
// "shadow-tls" with host (the site), password and version; sing-box runs it
// natively as a "shadowtls" outbound that the Shadowsocks outbound dials
// through (detour). xray has nothing like it.
//
// The SIP003 plugin string this reads, as clash.go writes it from a Clash
// entry: "shadow-tls;host=cloud.tencent.com;password=…;version=3", with fp=
// for the uTLS fingerprint when the entry gave one.

// shadowTLSTag is the companion outbound's tag.
const shadowTLSTag = "proxy-shadowtls"

type shadowTLSOpts struct {
	Host, Password, Fingerprint string
	Version                     int
}

// parseShadowTLSOpts reads the plugin options. ok is false without a password,
// which every version needs past v1 and which a config cannot connect
// without.
func parseShadowTLSOpts(opts string) (o shadowTLSOpts, ok bool) {
	for _, kv := range strings.Split(opts, ";") {
		k, v, _ := strings.Cut(strings.TrimSpace(kv), "=")
		switch strings.ToLower(strings.TrimSpace(k)) {
		case "host":
			o.Host = strings.TrimSpace(v)
		case "password", "passwd":
			o.Password = v
		case "version":
			o.Version, _ = strconv.Atoi(strings.TrimSpace(v))
		case "fp", "fingerprint", "client-fingerprint":
			o.Fingerprint = strings.ToLower(strings.TrimSpace(v))
		}
	}
	if o.Version < 1 || o.Version > 3 {
		// mihomo's own example writes version 2; sing-box would assume 1.
		o.Version = 2
	}
	return o, o.Password != ""
}

func isShadowTLSPlugin(name string) bool {
	return strings.EqualFold(strings.TrimSpace(name), "shadow-tls")
}

// singboxShadowTLSOutbound is the outbound the Shadowsocks one dials through:
// the TLS handshake with the camouflage site, to the server's own address.
func singboxShadowTLSOutbound(p *SSParams, o shadowTLSOpts) map[string]interface{} {
	fp := o.Fingerprint
	if !singboxFingerprints[fp] {
		fp = currentTLSFingerprint()
	}
	tls := map[string]interface{}{
		"enabled": true,
		"utls":    map[string]interface{}{"enabled": true, "fingerprint": fp},
	}
	if o.Host != "" {
		tls["server_name"] = o.Host
	}
	return map[string]interface{}{
		"type":        "shadowtls",
		"tag":         shadowTLSTag,
		"server":      p.Host,
		"server_port": p.Port,
		"version":     o.Version,
		"password":    o.Password,
		"tls":         tls,
	}
}

// singboxCompanions are the outbounds a node's own outbound dials through and
// that have to be in the config beside it — a Shadowsocks node behind
// ShadowTLS has one. Nil for every other node.
func singboxCompanions(n *Node) []interface{} {
	if n == nil || n.Kind != KindSS || n.SS == nil || !isShadowTLSPlugin(n.SS.PluginName) {
		return nil
	}
	o, ok := parseShadowTLSOpts(n.SS.PluginOpts)
	if !ok {
		return nil
	}
	return []interface{}{singboxShadowTLSOutbound(n.SS, o)}
}
