package core

import (
	"bytes"
	"encoding/binary"
	"io"
	"net"
	"strconv"
	"testing"
	"time"
)

// lanIPv4 is an address of this machine that is not loopback — what a device on
// the network would reach the proxy at.
func lanIPv4(t *testing.T) net.IP {
	t.Helper()
	addrs, _ := net.InterfaceAddrs()
	for _, a := range addrs {
		if n, ok := a.(*net.IPNet); ok {
			if ip := n.IP.To4(); ip != nil && !ip.IsLoopback() && !ip.IsLinkLocalUnicast() {
				return ip
			}
		}
	}
	t.Skip("no network address on this machine")
	return nil
}

// fakeSOCKSEngine answers a SOCKS5 client the way the engine behind Vair's
// port does: no auth (or a password), and a UDP ASSOCIATE answered with a
// relay on 127.0.0.1 that echoes every datagram back.
func fakeSOCKSEngine(t *testing.T, password bool) int {
	t.Helper()
	echo, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { echo.Close() })
	go func() {
		buf := make([]byte, 2048)
		for {
			n, from, err := echo.ReadFromUDP(buf)
			if err != nil {
				return
			}
			echo.WriteToUDP(buf[:n], from) //nolint:errcheck
		}
	}()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				b := make([]byte, 512)
				io.ReadFull(c, b[:2])         //nolint:errcheck
				io.ReadFull(c, b[:int(b[1])]) //nolint:errcheck
				if password {
					c.Write([]byte{0x05, 0x02})           //nolint:errcheck
					io.ReadFull(c, b[:2])                 //nolint:errcheck
					io.ReadFull(c, b[:int(b[1])+1])       //nolint:errcheck
					io.ReadFull(c, b[:int(b[int(b[1])])]) //nolint:errcheck
					c.Write([]byte{0x01, 0x00})           //nolint:errcheck
				} else {
					c.Write([]byte{0x05, 0x00}) //nolint:errcheck
				}
				io.ReadFull(c, b[:10]) //nolint:errcheck
				port := echo.LocalAddr().(*net.UDPAddr).Port
				rep := []byte{0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1}
				rep = binary.BigEndian.AppendUint16(rep, uint16(port))
				c.Write(rep)           //nolint:errcheck
				io.Copy(io.Discard, c) //nolint:errcheck
			}(c)
		}
	}()
	return ln.Addr().(*net.TCPAddr).Port
}

// associate does a client's UDP ASSOCIATE through the forwarder at addr and
// returns the relay address it was told to use.
func associate(t *testing.T, addr string, password bool) (*net.UDPAddr, net.Conn) {
	t.Helper()
	c, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	c.SetDeadline(time.Now().Add(5 * time.Second)) //nolint:errcheck
	b := make([]byte, 64)
	if password {
		c.Write([]byte{0x05, 0x01, 0x02})                                   //nolint:errcheck
		io.ReadFull(c, b[:2])                                               //nolint:errcheck
		c.Write([]byte{0x01, 4, 'u', 's', 'e', 'r', 4, 'p', 'a', 's', 's'}) //nolint:errcheck
		io.ReadFull(c, b[:2])                                               //nolint:errcheck
	} else {
		c.Write([]byte{0x05, 0x01, 0x00}) //nolint:errcheck
		io.ReadFull(c, b[:2])             //nolint:errcheck
	}
	c.Write([]byte{0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0}) //nolint:errcheck
	if _, err := io.ReadFull(c, b[:10]); err != nil {
		t.Fatal(err)
	}
	if b[1] != 0x00 || b[3] != 0x01 {
		t.Fatalf("reply %x", b[:10])
	}
	return &net.UDPAddr{IP: net.IP(append([]byte(nil), b[4:8]...)), Port: int(binary.BigEndian.Uint16(b[8:10]))}, c
}

// A device on the network: the relay address it is given is the one it reached
// the proxy at, and a datagram sent there comes back through the engine. It
// used to be 127.0.0.1 — the device itself.
func TestADeviceOnTheNetworkGetsAUDPRelayItCanReach(t *testing.T) {
	ip := lanIPv4(t)
	for _, password := range []bool{false, true} {
		engine := fakeSOCKSEngine(t, password)
		to := legTo(engine)
		counter := to.now.counter
		port, err := startCountingForwarder(t.Context(), ip.String(), 0, to, "proxy-socks")
		if err != nil {
			t.Fatal(err)
		}
		relay, _ := associate(t, net.JoinHostPort(ip.String(), strconv.Itoa(port)), password)
		if !relay.IP.Equal(ip) {
			t.Fatalf("password %v: relay %v, want the address the device used (%v)", password, relay, ip)
		}
		u, err := net.ListenUDP("udp", &net.UDPAddr{IP: ip})
		if err != nil {
			t.Fatal(err)
		}
		defer u.Close()
		msg := append([]byte{0, 0, 0, 1, 1, 1, 1, 1, 0, 53}, "hello"...)
		u.WriteToUDP(msg, relay)                           //nolint:errcheck
		u.SetReadDeadline(time.Now().Add(3 * time.Second)) //nolint:errcheck
		buf := make([]byte, 64)
		n, _, err := u.ReadFromUDP(buf)
		if err != nil || !bytes.Equal(buf[:n], msg) {
			t.Fatalf("password %v: answer %q, %v — want the datagram back", password, buf[:n], err)
		}
		if counter.Up.Load() == 0 || counter.Down.Load() == 0 {
			t.Errorf("password %v: the relay carried bytes it did not count", password)
		}
	}
}

// A program on this machine, and sing-box in TUN mode, get Vair's relay on
// 127.0.0.1 too, so that their UDP is counted: it used to go to the engine's
// own relay, past the counter, and UDP was missing from the traffic of a TUN
// session.
func TestUDPFromThisMachineIsCounted(t *testing.T) {
	for _, label := range []string{"proxy-socks", relayLabelTUN} {
		engine := fakeSOCKSEngine(t, label == relayLabelTUN)
		to := legTo(engine)
		counter := to.now.counter
		port, err := startCountingForwarder(t.Context(), "127.0.0.1", 0, to, label)
		if err != nil {
			t.Fatal(err)
		}
		relay, _ := associate(t, net.JoinHostPort("127.0.0.1", strconv.Itoa(port)), label == relayLabelTUN)
		if !relay.IP.IsLoopback() {
			t.Fatalf("%s: relay %v, want one on 127.0.0.1", label, relay)
		}
		u, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			t.Fatal(err)
		}
		defer u.Close()
		msg := append([]byte{0, 0, 0, 1, 1, 1, 1, 1, 0, 123}, bytes.Repeat([]byte{'x'}, 1000)...)
		for i := 0; i < 5; i++ {
			u.WriteToUDP(msg, relay)                           //nolint:errcheck
			u.SetReadDeadline(time.Now().Add(3 * time.Second)) //nolint:errcheck
			buf := make([]byte, 2048)
			if n, _, err := u.ReadFromUDP(buf); err != nil || n != len(msg) {
				t.Fatalf("%s: answer %d bytes, %v", label, n, err)
			}
		}
		up, down, server := counter.Up.Load(), counter.Down.Load(), counter.ServerDown.Load()
		if up < 5000 || down < 5000 || server < 5000 {
			t.Errorf("%s: counted up %d, down %d, from the server %d — want the 5000 bytes each way", label, up, down, server)
		}
	}
}

// The handshake parser sees through what it is fed in pieces, and leaves a
// CONNECT alone.
func TestTheSOCKSCommandIsReadInPieces(t *testing.T) {
	for _, tc := range []struct {
		in  []byte
		cmd byte
	}{
		{[]byte{5, 1, 0, 5, 3, 0, 1, 0, 0, 0, 0, 0, 0}, 3},
		{[]byte{5, 1, 2, 1, 1, 'u', 1, 'p', 5, 3, 0, 1, 0, 0, 0, 0, 0, 0}, 3},
		{[]byte{5, 1, 0, 5, 1, 0, 3, 3, 'a', '.', 'b', 0, 80}, 1},
	} {
		var w socksCmdWatch
		for _, b := range tc.in {
			w.feed([]byte{b})
		}
		if got := byte(w.cmd.Load()); got != tc.cmd {
			t.Errorf("%v: command %d, want %d", tc.in, got, tc.cmd)
		}
	}
}
