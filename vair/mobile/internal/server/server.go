// Package server is a VPN server as the user has it: a link, what it says, and
// where the server is.
package server

import (
	"errors"
	"strings"

	"vair/internal/enginecfg"
	"vair/internal/link"
)

// Parse reads a link. An error is what is wrong with it, or why no engine
// carries it.
func Parse(raw string) (*link.Node, error) {
	n, err := link.ParseNode(raw)
	if err != nil {
		return nil, err
	}
	if why := enginecfg.UnsupportedReason(n); why != "" {
		return nil, errors.New(why)
	}
	return n, nil
}

// Encrypts says whether the way to a server is encrypted by anything but what the
// sites themselves encrypt. Of a raw configuration only its transport is known
// here, so one with a cipher of its own may be called open, and none the other way
// round.
func Encrypts(n *link.Node) bool {
	if s := strings.ToLower(n.Security); s == "tls" || s == "reality" {
		return true
	}
	switch {
	case n.Vless != nil:
		return n.Vless.HasEncryption()
	case n.Vmess != nil:
		scy := strings.ToLower(strings.TrimSpace(n.Vmess.Scy))
		return scy != "none" && scy != "zero"
	case n.SS != nil:
		m := strings.ToLower(n.SS.Method)
		return m != "none" && m != "plain"
	case n.Trojan != nil, n.Proxy != nil:
		return false
	case n.JSON != nil:
		switch n.JSON.Protocol {
		case "wireguard", "hysteria", "hysteria2", "tuic", "ssh", "shadowsocks":
			return n.JSON.Security != "none" && n.JSON.Security != "plain" || n.JSON.Protocol != "shadowsocks"
		}
		return false
	}
	return true
}
