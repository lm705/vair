package core

import (
	"net"
	"testing"

	"vair/internal/osutil"
)

// The port field's verdicts that do not need another program on the machine.
func TestTheProxyPortCheck(t *testing.T) {
	if got := CheckProxyPort(0, 10818).State; got != "invalid" {
		t.Errorf("port 0: %q", got)
	}
	if got := CheckProxyPort(10818, 10818).State; got != "same" {
		t.Errorf("equal ports: %q", got)
	}
	if got := CheckProxyPort(webPort, 10818).State; got != "remote" {
		t.Errorf("the remote-access port: %q", got)
	}
	// A port this process listens on is Vair's own.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	if got := CheckProxyPort(port, 1).State; got != "ours" {
		t.Errorf("a port this program listens on: %q", got)
	}
	ln.Close()
	if got := CheckProxyPort(port, 1).State; got != "free" {
		t.Errorf("the same port, released: %q", got)
	}
}

// A program listening over IPv6 only is in a table of its own; a check that
// read the IPv4 one called its port free.
func TestAnIPv6ListenerIsSeen(t *testing.T) {
	ln, err := net.Listen("tcp6", "[::1]:0")
	if err != nil {
		t.Skipf("no IPv6 loopback here: %v", err)
	}
	defer ln.Close()
	port := ln.Addr().(*net.TCPAddr).Port
	if name, pid := osutil.ListeningOwner(port); name == "" || pid == 0 {
		t.Errorf("the IPv6 listener on %d was not found", port)
	}
}
