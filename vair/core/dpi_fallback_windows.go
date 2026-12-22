package core

import (
	"context"
	"errors"
	"net"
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
		ip := net.IP(s.Addr.AsSlice())
		var dns []string
		for _, d := range s.DNS {
			if d.Is4() {
				dns = append(dns, d.String())
			}
		}
		dial := func(ctx context.Context, network, addr string) (net.Conn, error) {
			d := &net.Dialer{Timeout: dpiFBProbe}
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
