//go:build !windows && !linux

package core

import (
	"context"
	"net"
)

// directPathDialer: there is no TUN mode here, so the ordinary route is the
// direct one.
func directPathDialer() (func(ctx context.Context, network, addr string) (net.Conn, error), []string, error) {
	d := &net.Dialer{Timeout: dpiFBProbe}
	return d.DialContext, nil, nil
}
