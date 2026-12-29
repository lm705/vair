package engine

import (
	"io"
	"net"
	"sync"
	"sync/atomic"
	"testing"

	"vair/mobile/internal/server"
	"vair/mobile/internal/settings"
	"vair/mobile/internal/testworld"
)

// counted passes connections on to a port of this machine, and counts them.
func counted(t *testing.T, to int) (port int, count *atomic.Int32) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	count = new(atomic.Int32)
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			count.Add(1)
			go func() {
				defer c.Close()
				s, err := net.DialTCP("tcp", nil, &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: to})
				if err != nil {
					return
				}
				defer s.Close()
				go func() { _, _ = io.Copy(s, c); _ = s.CloseWrite() }()
				_, _ = io.Copy(c, s)
			}()
		}
	}()
	return l.Addr().(*net.TCPAddr).Port, count
}

// With Mux several connections of the apps are one with the server.
// They do not say here that they are done with sending: Mux.Cool has only one end
// for both ways, and the answer would be cut off.
func TestMuxShares(t *testing.T) {
	s := testworld.Server{Addr: "127.0.0.1", Shadowsocks: testworld.FreePort(t), VLESS: testworld.FreePort(t), Name: echoName, IP: "127.0.0.1"}
	s.Run(t)
	echo := testworld.Echo(t)
	const apps = 8
	used := func(mux int, ends bool) int32 {
		t.Helper()
		port, count := counted(t, s.VLESS)
		n, err := server.Parse(s.VLESSLink(port, "test"))
		if err != nil {
			t.Fatal(err)
		}
		w := Wish{Settings: settings.Settings{Mux: mux}.Full()}
		r, _ := connectWith(t, n, w)
		var all sync.WaitGroup
		for range apps {
			all.Go(func() {
				if err := tcpEchoOf(r, echo, 1<<18, ends); err != nil {
					t.Errorf("Mux %d: %v", mux, err)
				}
			})
		}
		all.Wait()
		return count.Load()
	}
	if n := used(0, true); n != apps {
		t.Errorf("without Mux the server had %d connections of %d", n, apps)
	}
	if n := used(apps, false); n < 1 || n > 2 {
		t.Errorf("with Mux the server had %d connections", n)
	}
}
