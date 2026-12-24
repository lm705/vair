package dpi

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"strings"

	"vair/internal/leakcheck"
)

// directPathDialer dials from the first physical adapter's IPv4 address: bound
// to it, a connection leaves by that adapter rather than by the tunnel's routes
// (the leak check relies on the same), and the kill-switch's block lets this
// program out on purpose.
func directPathDialer() (func(ctx context.Context, network, addr string) (net.Conn, error), []string, error) {
	srcs, err := leakcheck.PhysicalSources()
	if err != nil {
		return nil, nil, err
	}
	for _, s := range srcs {
		if !s.Addr.Is4() {
			continue
		}
		ip4 := net.IP(s.Addr.AsSlice())
		// A resolver may be written by an IPv6 address: that one is asked from an
		// IPv6 address of the same kind of adapter.
		var ip6 net.IP
		for _, o := range srcs {
			if o.Addr.Is6() && !o.Addr.IsLinkLocalUnicast() {
				ip6 = net.IP(o.Addr.AsSlice())
				break
			}
		}
		var dns []string
		for _, d := range s.DNS {
			if d.Is4() {
				dns = append(dns, d.String())
			}
		}
		dial := func(ctx context.Context, network, addr string) (net.Conn, error) {
			ip := ip4
			if a, err := netip.ParseAddrPort(addr); err == nil && a.Addr().Is6() {
				if ip = ip6; ip == nil {
					return nil, errors.New("no IPv6 address besides the tunnel")
				}
			}
			d := &net.Dialer{Timeout: fbProbe}
			if strings.HasPrefix(network, "udp") {
				d.LocalAddr = &net.UDPAddr{IP: ip}
			} else {
				d.LocalAddr = &net.TCPAddr{IP: ip}
			}
			return d.DialContext(ctx, network, addr)
		}
		return dial, dns, nil
	}
	return nil, nil, errors.New("no network adapter with an IPv4 address besides the tunnel")
}
