package core

import (
	"bytes"
	"crypto/tls"
	"encoding/binary"
	"io"
	"net"
	"strconv"
	"testing"
	"time"
)

// clientHello is a real ClientHello for name, as crypto/tls writes it.
func clientHello(t *testing.T, name string) []byte {
	t.Helper()
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	go func() {
		c := tls.Client(a, &tls.Config{ServerName: name, InsecureSkipVerify: true})
		c.Handshake() //nolint:errcheck
	}()
	buf := make([]byte, 8<<10)
	b.SetReadDeadline(time.Now().Add(2 * time.Second)) //nolint:errcheck
	n, err := io.ReadAtLeast(b, buf, 5)
	if err != nil {
		t.Fatal(err)
	}
	want := 5 + int(binary.BigEndian.Uint16(buf[3:5]))
	for n < want {
		m, err := b.Read(buf[n:])
		if err != nil {
			t.Fatal(err)
		}
		n += m
	}
	return buf[:n]
}

// What is read off a client's bytes, fed the way they arrive — in pieces.
func TestTheRequestIsReadAsItGoesBy(t *testing.T) {
	hello := clientHello(t, "example.com")
	socks := func(auth bool, req []byte) []byte {
		out := []byte{0x05, 0x01, 0x00}
		if auth {
			out = []byte{0x05, 0x01, 0x02, 0x01, 4, 'u', 's', 'e', 'r', 4, 'p', 'a', 's', 's'}
		}
		return append(out, req...)
	}
	reqName := append(append([]byte{0x05, 0x01, 0x00, 0x03, 11}, "example.com"...), 0x01, 0xBB)
	reqIP := []byte{0x05, 0x01, 0x00, 0x01, 93, 184, 216, 34, 0x01, 0xBB}
	reqIP6 := append([]byte{0x05, 0x01, 0x00, 0x04}, append(net.ParseIP("2001:db8::1").To16(), 0x01, 0xBB)...)
	for _, tc := range []struct {
		name       string
		in         []byte
		dest, sees string
	}{
		{"http connect", []byte("CONNECT youtube.com:443 HTTP/1.1\r\nHost: youtube.com\r\n\r\n"), "youtube.com:443", ""},
		{"http connect to an address, then TLS", append([]byte("CONNECT 93.184.216.34:443 HTTP/1.1\r\n\r\n"), hello...), "93.184.216.34:443", "example.com"},
		{"plain http", []byte("GET http://example.com/path HTTP/1.1\r\nHost: example.com\r\n\r\n"), "example.com:80", ""},
		{"socks5 name", socks(false, reqName), "example.com:443", ""},
		{"socks5 address, then TLS", append(socks(false, reqIP), hello...), "93.184.216.34:443", "example.com"},
		{"socks5 with a password, then TLS", append(socks(true, reqIP), hello...), "93.184.216.34:443", "example.com"},
		{"socks5 address, then plain http", append(socks(false, []byte{0x05, 0x01, 0x00, 0x01, 93, 184, 216, 34, 0x00, 0x50}), "GET / HTTP/1.1\r\nHost: example.com:80\r\n\r\n"...), "93.184.216.34:80", "example.com"},
		{"socks5 IPv6", socks(false, reqIP6), "[2001:db8::1]:443", ""},
		{"not a request", []byte("hello there, this is not a proxy protocol\r\n"), "", ""},
		{"socks5 UDP associate", socks(false, []byte{0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0}), "", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var dest, name string
			s := newDestSpy(func(d string) { dest = d }, func(n string) { name = n })
			for i := 0; i < len(tc.in); i += 3 { // three bytes at a time
				j := i + 3
				if j > len(tc.in) {
					j = len(tc.in)
				}
				s.feed(tc.in[i:j])
			}
			if dest != tc.dest || name != tc.sees {
				t.Errorf("dest %q name %q, want %q %q", dest, name, tc.dest, tc.sees)
			}
		})
	}
}

// The case that never worked: sing-box's SOCKS5 client sends the greeting,
// waits for the method reply, then sends the request — and the relay, reading
// one chunk, never learned where the connection went. Through the real relay:
// the row appears with the name the client meant and the bytes it carried.
func TestATunnelConnectionGetsItsRowAndItsBytes(t *testing.T) {
	recordConnections(t)
	conns.Lock()
	conns.m = map[int64]*connEntry{}
	conns.Unlock()
	defer ClearConnectionTotals()

	// The engine's SOCKS port: no auth, CONNECT, then an echo of 1000 bytes.
	eng, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer eng.Close()
	go func() {
		c, err := eng.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		buf := make([]byte, 4096)
		io.ReadFull(c, buf[:3])                                   //nolint:errcheck
		c.Write([]byte{0x05, 0x00})                               //nolint:errcheck
		io.ReadFull(c, buf[:10])                                  //nolint:errcheck
		c.Write([]byte{0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0}) //nolint:errcheck
		c.Read(buf)                                               //nolint:errcheck
		c.Write(bytes.Repeat([]byte{'x'}, 1000))                  //nolint:errcheck
		time.Sleep(300 * time.Millisecond)
	}()
	_, engPort, _ := net.SplitHostPort(eng.Addr().String())
	var counter trafficCounter
	port, err := startCountingForwarder(t.Context(), "127.0.0.1", 0, mustAtoi(t, engPort), &counter, relayLabelTUN)
	if err != nil {
		t.Fatal(err)
	}

	c, err := net.Dial("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	reply := make([]byte, 10)
	c.Write([]byte{0x05, 0x01, 0x00})                                     //nolint:errcheck
	io.ReadFull(c, reply[:2])                                             //nolint:errcheck
	c.Write([]byte{0x05, 0x01, 0x00, 0x01, 93, 184, 216, 34, 0x01, 0xBB}) //nolint:errcheck
	io.ReadFull(c, reply)                                                 //nolint:errcheck
	c.Write(clientHello(t, "example.com"))                                //nolint:errcheck
	got := make([]byte, 1000)
	io.ReadFull(c, got) //nolint:errcheck

	rows := LiveConnections()
	if len(rows) != 1 {
		t.Fatalf("rows = %+v, want the connection", rows)
	}
	r := rows[0]
	if r.Dest != "example.com:443" || !r.Exact || r.Down < 1000 || r.Up == 0 {
		t.Errorf("row = %+v, want example.com:443 with its bytes", r)
	}
}

func mustAtoi(t *testing.T, s string) int {
	t.Helper()
	n, err := strconv.Atoi(s)
	if err != nil {
		t.Fatal(err)
	}
	return n
}
