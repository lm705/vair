package server

import (
	"context"
	"fmt"
	"net"
	"net/url"
	"strings"

	"vair/internal/link"
	"vair/mobile/internal/phone"
)

// Resolve puts addresses in place of the server's names, as the desktop
// program does before it starts an engine (core/preresolve.go), and keeps the
// name for TLS. Without an answer there is no connection, and the reason is
// said.
func Resolve(ctx context.Context, r *phone.Resolver, n *link.Node) error {
	return resolveWith(n, r.Private(), func(name string) (string, error) {
		ips, err := r.Lookup(ctx, name)
		if err != nil {
			return "", err
		}
		return ips[0].String(), nil
	})
}

// resolveWith is Resolve with the lookup given, and the server to be asked over
// HTTPS.
func resolveWith(n *link.Node, private string, lookup func(string) (string, error)) error {
	// The name TLS would present has to be written down before the address
	// takes its place, and so does the Host header of the transports with one.
	sp := n.Stream()
	if sp != nil && sp.Security == "tls" && sp.SNI == "" {
		sp.SNI = sp.TLSServerName()
	}
	if d := n.XHTTPDownload(); d.Address() != "" {
		ip, err := lookup(d.Address())
		if err != nil {
			return err
		}
		if ip != d.Address() {
			d.SetAddress(ip)
		}
	}
	name := n.Host
	hosts, sni := addressFields(n)
	if n.Kind == link.KindJSON && n.JSON != nil {
		ip, err := lookup(n.JSON.Host)
		if err != nil {
			return err
		}
		if ip != n.JSON.Host {
			link.KeepJSONHostHeader(n.JSON, n.JSON.Host)
			link.SetJSONServer(n.JSON, ip)
			if link.JSONUsesTLS(n.JSON) && link.JSONSNI(n.JSON) == "" {
				link.SetJSONSNI(n.JSON, n.JSON.Host)
			}
			n.JSON.Host, n.Host = ip, ip
		}
	} else {
		if hosts == nil {
			return fmt.Errorf("no address in a %s link", n.Kind)
		}
		ip, err := lookup(*hosts)
		if err != nil {
			return err
		}
		if ip != *hosts && sni != nil && *sni == "" {
			*sni = *hosts
		}
		*hosts, n.Host = ip, ip
	}
	if sp != nil {
		keepHostHeader(sp, name)
	}
	n.EachECH(func(v string) string { return privateECH(v, private) })
	return nil
}

// addressFields are where a server's link keeps its host and the name for TLS
// (nil for a protocol without one).
func addressFields(n *link.Node) (host, sni *string) {
	switch {
	case n.Vless != nil:
		return &n.Vless.Host, &n.Vless.SNI
	case n.Trojan != nil:
		return &n.Trojan.Host, &n.Trojan.SNI
	case n.Vmess != nil:
		return &n.Vmess.Host, &n.Vmess.SNI
	case n.SS != nil:
		return &n.SS.Host, nil
	case n.Hysteria2 != nil:
		return &n.Hysteria2.Host, &n.Hysteria2.SNI
	case n.Hysteria != nil:
		return &n.Hysteria.Host, &n.Hysteria.SNI
	case n.TUIC != nil:
		return &n.TUIC.Host, &n.TUIC.SNI
	case n.AnyTLS != nil:
		return &n.AnyTLS.Host, &n.AnyTLS.SNI
	case n.WireGuard != nil:
		return &n.WireGuard.Host, nil
	case n.Proxy != nil:
		if n.Proxy.TLS {
			return &n.Proxy.Host, &n.Proxy.SNI
		}
		return &n.Proxy.Host, nil
	}
	return nil, nil
}

func keepHostHeader(sp *link.StreamParams, server string) {
	switch sp.TransportName() {
	case "ws", "httpupgrade", "xhttp", "h2":
	default:
		return
	}
	if sp.Host2 != "" {
		return
	}
	if sp.Security == "tls" || sp.Security == "reality" {
		sp.Host2 = sp.SNI
	} else if net.ParseIP(server) == nil {
		sp.Host2 = server
	}
}

// privateECH sends xray's own question for a server's ECH keys to private, a
// server asked over HTTPS, when the link would have it asked in the clear, or of
// a resolver that has to be looked up first.
func privateECH(v, private string) string {
	name, resolver := "", v
	if i := strings.LastIndex(v, "+"); i >= 0 {
		name, resolver = v[:i+1], v[i+1:]
	}
	u, err := url.Parse(resolver)
	if err != nil || !strings.Contains(resolver, "://") {
		return v // the keys themselves
	}
	if net.ParseIP(u.Hostname()) != nil && u.Scheme == "https" {
		return v
	}
	return name + private
}
