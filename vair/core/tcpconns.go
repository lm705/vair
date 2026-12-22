package core

import "net"

// tcpConn is one TCP connection of this machine.
type tcpConn struct {
	Remote  net.IP
	Port    int
	State   string // connecting, established, closing; "" for anything else
	Program string // "" when the program is not ours to look at
}
