package osutil

import (
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func holdersOf(t testing.TB, from netip.AddrPort) []UDPHolder {
	t.Helper()
	all, err := UDPHolders(map[uint16]bool{from.Port(): true})
	if err != nil {
		t.Fatal(err)
	}
	return HoldersOf(all, from)
}

// The system tells a socket from the next one with the same port, whatever addresses
// they are bound to, and names the program.
func TestWhoHasAPort(t *testing.T) {
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	const seen4, seen6 = "192.0.2.77", "2001:db8::77" // where its datagrams come from
	for _, c := range []struct{ network, seen string }{{"udp4", seen4}, {"udp6", seen6}, {"udp", seen4}, {"udp", seen6}} {
		open := func(port int) (*net.UDPConn, netip.AddrPort) {
			u, err := net.ListenUDP(c.network, &net.UDPAddr{Port: port})
			if err != nil {
				t.Skip(err)
			}
			t.Cleanup(func() { u.Close() })
			return u, netip.AddrPortFrom(netip.MustParseAddr(c.seen), uint16(u.LocalAddr().(*net.UDPAddr).Port))
		}
		u, from := open(0)
		first := holdersOf(t, from)
		if len(first) != 1 || !first[0].Same(holdersOf(t, from)[0]) {
			t.Fatalf("%s %s: %+v", c.network, c.seen, first)
		}
		if p := first[0].Program(); !strings.EqualFold(filepath.Base(p), filepath.Base(self)) || !filepath.IsAbs(p) {
			t.Errorf("%s: the program is %q", c.network, p)
		}
		u.Close()
		if left := holdersOf(t, from); len(left) != 0 {
			t.Errorf("%s %s: after the end %+v", c.network, c.seen, left)
		}
		time.Sleep(20 * time.Millisecond) // a tick of the clock
		open(int(from.Port()))
		if next := holdersOf(t, from); len(next) != 1 || next[0].Same(first[0]) {
			t.Errorf("%s %s: after the first %+v the next is %+v", c.network, c.seen, first, next)
		}
	}
	if (UDPHolder{Local: netip.MustParseAddrPort("192.0.2.1:9")}).SendsFrom(netip.MustParseAddrPort("192.0.2.2:9")) {
		t.Error("a socket sends from an address it is not bound to")
	}
	if !IsLocal(netip.MustParseAddr("127.0.0.1")) || IsLocal(netip.MustParseAddr(seen4)) {
		t.Error("what is this computer's address is told wrongly")
	}
}

func BenchmarkUDPHolders(b *testing.B) {
	for b.Loop() {
		if _, err := UDPHolders(map[uint16]bool{5353: true}); err != nil {
			b.Fatal(err)
		}
	}
}
