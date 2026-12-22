package core

import (
	"context"
	"errors"
	"net"
	"syscall"

	"golang.org/x/sys/unix"

	"vair/internal/leakcheck"
)

// directPathDialer dials from a socket bound to the first physical interface
// with an IPv4 address (SO_BINDTODEVICE, which an ordinary program may set
// since Linux 5.7 — the leak check does the same): it leaves by that interface,
// not by the tunnel's routes. While the kill-switch's block stands the app is
// held in like any program, and the check does not run (dpiFallbackActive).
func directPathDialer() (func(ctx context.Context, network, addr string) (net.Conn, error), []string, error) {
	srcs, err := leakcheck.PhysicalSources()
	if err != nil {
		return nil, nil, err
	}
	for _, s := range srcs {
		if !s.Addr.Is4() {
			continue
		}
		dev := s.Adapter
		var dns []string
		for _, d := range s.DNS {
			if d.Is4() {
				dns = append(dns, d.String())
			}
		}
		dial := func(ctx context.Context, network, addr string) (net.Conn, error) {
			d := &net.Dialer{Timeout: dpiFBProbe, Control: func(_, _ string, c syscall.RawConn) error {
				var serr error
				if err := c.Control(func(fd uintptr) {
					serr = unix.SetsockoptString(int(fd), unix.SOL_SOCKET, unix.SO_BINDTODEVICE, dev)
				}); err != nil {
					return err
				}
				return serr
			}}
			return d.DialContext(ctx, network, addr)
		}
		return dial, dns, nil
	}
	return nil, nil, errors.New("no network interface with an IPv4 address besides the tunnel")
}
