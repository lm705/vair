package link

import (
	"strings"
)

// Handshake is what a connection to a node's server opens with on the wire: the
// packets a provider's DPI can tell it by, and the DPI bypass acts on.
type Handshake struct {
	Kind HandshakeKind
	// SNI is the name a TLS one asks for, "" when the node gives none (or, a raw
	// configuration, keeps it in its own JSON).
	SNI string
	// Ports are the UDP ports the connection moves between, as the node lists
	// them; "" for one that stays on the server's port.
	Ports string
}

type HandshakeKind int

const (
	// NoHandshake: nothing to recognise — no TLS, a cipher of the protocol's
	// own, or a handshake hidden under an obfuscation.
	NoHandshake        HandshakeKind = iota
	TLSHandshake                     // over TCP; REALITY's looks the same
	QUICHandshake                    // a QUIC Initial
	WireGuardHandshake               // a WireGuard handshake initiation
)

// Handshake is the node's.
func (n *Node) Handshake() Handshake {
	if n == nil {
		return Handshake{}
	}
	if sp := n.Stream(); sp != nil {
		return sp.handshake()
	}
	switch {
	case n.Proxy != nil && n.Proxy.TLS:
		return Handshake{Kind: TLSHandshake, SNI: n.Proxy.SNI}
	case n.AnyTLS != nil:
		return Handshake{Kind: TLSHandshake, SNI: n.AnyTLS.SNI}
	case n.SS != nil:
		return n.SS.handshake()
	case n.Hysteria2 != nil && n.Hysteria2.ObfsType == "": // an obfuscated Initial is noise
		return Handshake{Kind: QUICHandshake, Ports: n.Hysteria2.Ports}
	case n.Hysteria != nil && n.Hysteria.Obfs == "" && (n.Hysteria.Protocol == "" || n.Hysteria.Protocol == "udp"):
		// Its other transports, faketcp and wechat-video, are not QUIC on the wire.
		return Handshake{Kind: QUICHandshake, Ports: n.Hysteria.Ports}
	case n.TUIC != nil:
		return Handshake{Kind: QUICHandshake}
	case n.WireGuard != nil:
		return Handshake{Kind: WireGuardHandshake}
	case n.JSON != nil:
		return n.JSON.handshake()
	}
	return Handshake{}
}

func (sp *StreamParams) handshake() Handshake {
	h := Handshake{Kind: streamHandshake(sp.TransportName(), sp.Security, SplitALPN(sp.ALPN), JSONObject(sp.FinalMask))}
	if h.Kind == TLSHandshake {
		h.SNI = sp.SNI
		if strings.EqualFold(sp.Security, "tls") {
			h.SNI = sp.TLSServerName()
		}
	}
	return h
}

// streamHandshake is what a transport opens with, as xray and sing-box run it.
func streamHandshake(network, security string, alpn []string, masks map[string]interface{}) HandshakeKind {
	security = strings.ToLower(security)
	kind := TLSHandshake
	switch {
	case security != "tls" && security != "reality" && security != "xtls":
		return NoHandshake
	case network == "kcp":
		return NoHandshake // the TLS is inside mKCP's own packets
	case network == "quic",
		// xray's rule for xhttp: HTTP/3 when h3 is the only protocol offered,
		// and never with REALITY.
		network == "xhttp" && security == "tls" && len(alpn) == 1 && alpn[0] == "h3":
		kind = QUICHandshake
	}
	layer := "tcp"
	if kind == QUICHandshake {
		layer = "udp"
	}
	if maskHides(masks, layer) {
		return NoHandshake
	}
	return kind
}

// maskHides reports whether a finalmask changes the packets themselves.
// Fragmenting a handshake, or sending noise ahead of it, leaves it as it is.
func maskHides(masks map[string]interface{}, layer string) bool {
	list, _ := masks[layer].([]interface{})
	for _, item := range list {
		mask, _ := item.(map[string]interface{})
		switch strings.ToLower(JSONStr(mask["type"])) {
		case "fragment", "noise":
		default:
			return true
		}
	}
	return false
}

// handshake of a Shadowsocks server is that of its plugin: on its own the
// protocol has none. simple-obfs only imitates one ("obfs=tls").
func (p *SSParams) handshake() Handshake {
	switch strings.ToLower(strings.TrimSpace(p.PluginName)) {
	case "shadow-tls":
		o, _ := ParseShadowTLSOpts(p.PluginOpts)
		return Handshake{Kind: TLSHandshake, SNI: o.Host}
	case "v2ray-plugin":
		h, tls := Handshake{Kind: TLSHandshake}, false
		for _, kv := range strings.Split(p.PluginOpts, ";") {
			k, v, _ := strings.Cut(strings.TrimSpace(kv), "=")
			switch k {
			case "tls":
				tls = true
			case "host":
				h.SNI = v
			case "mode":
				if v == "quic" {
					h.Kind = QUICHandshake
				}
			}
		}
		if tls {
			return h
		}
	}
	return Handshake{}
}

func (p *JSONParams) handshake() Handshake {
	if p.Engine == "xray" {
		stream := jsonMap(p.Outbound, "streamSettings")
		masks := jsonMap(stream, "finalmask")
		switch p.Protocol {
		case "wireguard":
			if maskHides(masks, "udp") {
				return Handshake{}
			}
			return Handshake{Kind: WireGuardHandshake}
		case "hysteria":
			if maskHides(masks, "udp") {
				return Handshake{}
			}
			return Handshake{Kind: QUICHandshake, Ports: FirstNonEmpty(
				JSONStr(jsonMap(jsonMap(masks, "quicParams"), "udpHop")["ports"]),
				JSONStr(jsonMap(jsonMap(stream, "hysteriaSettings"), "udphop")["port"]))}
		}
		return Handshake{Kind: streamHandshake(StreamNetwork(p.Network), p.Security,
			jsonStrings(jsonMap(stream, "tlsSettings")["alpn"]), masks)}
	}
	switch p.Protocol {
	case "hysteria", "hysteria2":
		// A password for Hysteria's obfuscation, an object for Hysteria2's.
		if JSONStr(p.Outbound["obfs"]) != "" || JSONStr(jsonMap(p.Outbound, "obfs")["type"]) != "" {
			return Handshake{}
		}
		return Handshake{Kind: QUICHandshake, Ports: strings.Join(jsonStrings(p.Outbound["server_ports"]), ",")}
	case "tuic":
		return Handshake{Kind: QUICHandshake}
	case "naive":
		if JSONBool(p.Outbound["quic"]) {
			return Handshake{Kind: QUICHandshake}
		}
	}
	return Handshake{Kind: streamHandshake(StreamNetwork(p.Network), p.Security, nil, nil)}
}

// jsonStrings is a list of strings, which both engines also take as one string:
// xray with commas between them.
func jsonStrings(v interface{}) []string {
	list, ok := v.([]interface{})
	if !ok {
		return SplitALPN(JSONStr(v))
	}
	var out []string
	for _, x := range list {
		if s := JSONStr(x); s != "" {
			out = append(out, s)
		}
	}
	return out
}
