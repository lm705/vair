package osutil

import (
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// Both tables are read, and read right: a connection over IPv6 loopback is
// found with its address, its port and this process as its owner. The layout
// of the IPv6 row is the thing being checked — a field out of place reads as a
// wrong port or a wrong program, not as an error.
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

	for _, c := range TCPConns() {
		if c.Remote.Equal(net.IPv6loopback) && c.Port == port {
			if want := filepath.Base(os.Args[0]); !strings.EqualFold(c.Program, want) {
				t.Errorf("program = %q, want this one (%q)", c.Program, want)
			}
			if c.State != "established" {
				t.Errorf("state = %q, want established", c.State)
			}
			return
		}
	}
	t.Fatalf("the connection to %s is not in the table", ln.Addr())
}
