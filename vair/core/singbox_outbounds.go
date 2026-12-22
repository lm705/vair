package core

import (
	"fmt"
	"strconv"
	"strings"

	"vair/internal/link"
)

// sing-box outbounds and endpoints of the protocols that have a file of their own.

// singboxOutboundAnyTLS builds the sing-box "anytls" outbound. TLS is not
// optional for it. The idle-session settings keep sing-box's defaults.
func singboxOutboundAnyTLS(p *link.AnyTLSParams) map[string]interface{} {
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
		fp = currentTLSFingerprint()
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
		out = append(out, fmt.Sprintf("%d:%d", a, b))
	}
	return out
}

// shadowTLSTag is the companion outbound's tag.
const shadowTLSTag = "proxy-shadowtls"

// singboxShadowTLSOutbound is the outbound the Shadowsocks one dials through:
// the TLS handshake with the camouflage site, to the server's own address.
func singboxShadowTLSOutbound(p *link.SSParams, o link.ShadowTLSOpts) map[string]interface{} {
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
func singboxCompanions(n *link.Node) []interface{} {
	if n == nil || n.Kind != link.KindSS || n.SS == nil || !link.IsShadowTLSPlugin(n.SS.PluginName) {
		return nil
	}
	o, ok := link.ParseShadowTLSOpts(n.SS.PluginOpts)
	if !ok {
		return nil
	}
	return []interface{}{singboxShadowTLSOutbound(n.SS, o)}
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
func singboxOutboundProxy(p *link.ProxyParams, tag string) map[string]interface{} {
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
			"utls": map[string]interface{}{"enabled": true, "fingerprint": currentTLSFingerprint()}}
		if p.SNI != "" {
			tls["server_name"] = p.SNI
		} else {
			tls["server_name"] = p.Host
		}
		out["tls"] = tls
	}
	return out
}
