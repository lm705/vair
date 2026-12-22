package core

import "vair/internal/link"

// Mux — many connections of the programs inside one connection to the server.
//
// Off by default: it is the server that has to unpack it, and only some can.
// Written only for what is sure to be understood on the far side:
//   - xray's Mux.Cool, on VLESS and VMess configurations that run on xray —
//     their servers are xray or v2ray, which take Mux.Cool on every inbound.
//     Not Trojan or Shadowsocks: trojan-go, shadowsocks-rust and Outline
//     servers are common and do not speak it.
//   - not with XTLS Vision, which carries its own traffic shaping and gives up
//     TCP multiplexing; not over xhttp, which has its own (XMUX).
//   - not on sing-box: its multiplexing (smux/yamux/h2mux) is its own wire
//     format, which an xray server — most servers — does not read.
// A raw JSON configuration keeps what it says.

const (
	defaultMuxConcurrency = 8
	maxMuxConcurrency     = 1024 // xray's own ceiling
)

// currentMux reports whether Mux is on and how many connections share one.
func currentMux() (bool, int) {
	settingsMu.RLock()
	on, n := appSettings.MuxEnabled, appSettings.MuxConcurrency
	settingsMu.RUnlock()
	switch {
	case n <= 0:
		n = defaultMuxConcurrency
	case n > maxMuxConcurrency:
		n = maxMuxConcurrency
	}
	return on, n
}

// muxEligible reports whether a node's xray outbound can carry Mux.Cool (see
// the list above).
func muxEligible(n *link.Node) bool {
	if n == nil {
		return false
	}
	switch n.Kind {
	case link.KindVLESS:
		if n.Vless == nil || n.Vless.Flow != "" {
			return false
		}
	case link.KindVMess:
		if n.Vmess == nil {
			return false
		}
	default:
		return false
	}
	return n.Stream().TransportName() != "xhttp"
}

// applyXrayMux adds the mux block to a node's xray outbound when the setting
// is on and the node can take it.
func applyXrayMux(ob map[string]interface{}, n *link.Node) map[string]interface{} {
	if ob == nil {
		return nil
	}
	if on, conc := currentMux(); on && muxEligible(n) {
		ob["mux"] = map[string]interface{}{"enabled": true, "concurrency": conc}
	}
	return ob
}
