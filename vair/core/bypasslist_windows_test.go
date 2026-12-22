//go:build windows

package core

import (
	"net"
	"os"
	"strconv"
	"testing"
)

// Both tables are read, and read right: a connection over IPv6 loopback is
// found with its address, its port and this process as its owner. The layout
// of the IPv6 row is the thing being checked — a field out of place reads as a
// wrong port or a wrong pid, not as an error.
func TestTheMachineTableHasIPv6Too(t *testing.T) {
	ln, err := net.Listen("tcp6", "[::1]:0")
	if err != nil {
		t.Skip("no IPv6 loopback here:", err)
	}
	defer ln.Close()
	go func() {
		if c, err := ln.Accept(); err == nil {
			defer c.Close()
			c.Read(make([]byte, 1)) //nolint:errcheck
		}
	}()
	c, err := net.Dial("tcp6", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_, ps, _ := net.SplitHostPort(ln.Addr().String())
	port, _ := strconv.Atoi(ps)

	for _, r := range machineTCP() {
		if r.remote.Equal(net.IPv6loopback) && r.port == port {
			if r.pid != uint32(os.Getpid()) {
				t.Errorf("pid = %d, want this process (%d)", r.pid, os.Getpid())
			}
			if r.state != 5 {
				t.Errorf("state = %d, want established", r.state)
			}
			return
		}
	}
	t.Fatalf("the connection to %s is not in the table", ln.Addr())
}
