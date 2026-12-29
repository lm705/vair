package testworld

import (
	"encoding/binary"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"testing"
)

// SeenAt is a page that says who asks for it, as Cloudflare's does; as may have it
// say something else of an address.
func SeenAt(t *testing.T, addr string, as func(ip string) string) (page string) {
	l, err := net.Listen("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	s := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ip, _, _ := net.SplitHostPort(r.RemoteAddr)
		if as != nil {
			ip = as(ip)
		}
		fmt.Fprintf(w, "fl=1\nh=%s\nip=%s\nts=1\nloc=NL\ntls=off\n", r.Host, ip)
	})}
	t.Cleanup(func() { _ = s.Close() })
	go func() { _ = s.Serve(l) }()
	return "http://" + l.Addr().String() + "/"
}

// STUNAt is a STUN server, over IPv4. One of the older kind says the address as it
// is, and not hidden from the routers on the way.
func STUNAt(t *testing.T, addr string, older bool) (at string) {
	const header, bound, mapped, xored = 20, 0x0101, 0x0001, 0x0020
	c, err := net.ListenPacket("udp4", addr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	go func() {
		b := make([]byte, 1500)
		for {
			n, who, err := c.ReadFrom(b)
			if err != nil {
				return
			}
			if n != header {
				continue
			}
			seen, _ := netip.ParseAddrPort(who.String())
			ip, kind := seen.Addr().Unmap().As4(), uint16(mapped)
			if !older {
				kind = xored
				for i := range ip {
					ip[i] ^= b[4+i]
				}
			}
			out := binary.BigEndian.AppendUint16(nil, bound)
			out = binary.BigEndian.AppendUint16(out, 8+12)
			out = append(out, b[4:header]...)
			out = append(out, 0x80, 0x22, 0, 3, 'a', 'b', 'c', 0) // SOFTWARE, filled to four
			out = append(binary.BigEndian.AppendUint16(out, kind), 0, 8, 0, 1, 0, 0)
			_, _ = c.WriteTo([]byte("noise"), who)
			_, _ = c.WriteTo(append(out, ip[:]...), who)
		}
	}()
	return c.LocalAddr().String()
}
