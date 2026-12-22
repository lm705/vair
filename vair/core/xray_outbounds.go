package core

import "vair/internal/link"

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
