package core

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"vair/internal/enginecfg"
	"vair/internal/link"
)

// A placeholder address (FakeIP) from before a switch leads nowhere after it.
// sing-box forgets the table with every start: such an address was refused
// while nobody had it yet, and then it was another site's. A server run by
// sing-box was asked for that other site, and a program on "Apps without VPN"
// was connected to it directly, its name asked of the Direct DNS.
//
// The configurations are the tunnel's, run by the real engines, with a listener
// in the adapter's place.
func TestAnOldPlaceholderLeadsNowhere(t *testing.T) {
	xray, singbox := e26Engines(t)
	if xray == "" || singbox == "" {
		t.Skip("xray / sing-box not in bin/ (scripts/download-engines.*) and VAIR_TEST_XRAY / VAIR_TEST_SINGBOX unset")
	}
	settingsMu.Lock()
	saved := appSettings
	settingsMu.Unlock()
	t.Cleanup(func() { settingsMu.Lock(); appSettings = saved; settingsMu.Unlock() })

	const one, two = "one.example.com", "two.example.com"
	sites := map[string]string{one: "127.0.0.2", two: "127.0.0.3"}
	port, server := e26FreePort(t), e26FreePort(t)
	for name, addr := range sites {
		fakeSite(t, net.JoinHostPort(addr, strconv.Itoa(port)), name)
	}
	directDNS, asked := fakeDirectDNS(t, sites)
	e26Server(t, xray, []string{"run", "-c"}, map[string]interface{}{
		"log": map[string]interface{}{"loglevel": "warning"},
		"dns": map[string]interface{}{"hosts": sites, "servers": []string{"localhost"}},
		"inbounds": []interface{}{map[string]interface{}{
			"listen": "127.0.0.1", "port": server, "protocol": "vless",
			"settings":       map[string]interface{}{"clients": []interface{}{map[string]interface{}{"id": e26UUID}}, "decryption": "none"},
			"streamSettings": map[string]interface{}{"network": "ws", "wsSettings": map[string]interface{}{"path": "/ws"}},
		}},
		"outbounds": []interface{}{map[string]interface{}{"protocol": "freedom",
			"streamSettings": map[string]interface{}{"sockopt": map[string]interface{}{"domainStrategy": "ForceIPv4"}},
			"settings": map[string]interface{}{"finalRules": []interface{}{
				map[string]interface{}{"action": "allow", "ip": []string{"127.0.0.0/8"}}}}}},
	}, server)
	node := []*link.Node{mustNode(t, "vless://"+e26UUID+"@127.0.0.1:"+strconv.Itoa(server)+"?type=ws&path=%2Fws")}

	// connect starts a session of its own and returns the listener's port.
	connect := func(t *testing.T, engine string) int {
		session := tunSession()
		var cfg map[string]interface{}
		if engine == "xray" {
			httpPort, socksPort := e26FreePort(t), e26FreePort(t)
			e26Server(t, xray, []string{"run", "-c"}, session.XrayBehindTUN(node, httpPort, socksPort), socksPort)
			cfg = session.HybridTUN(node, "vair-test", socksPort)
		} else {
			cfg = session.SingboxTUN(node, "vair-test")
		}
		for i, raw := range cfg["dns"].(map[string]interface{})["servers"].([]interface{}) {
			if raw.(map[string]interface{})["tag"] == "dns-direct" {
				cfg["dns"].(map[string]interface{})["servers"].([]interface{})[i] = map[string]interface{}{
					"tag": "dns-direct", "type": "udp", "server": "127.0.0.1", "server_port": directDNS}
			}
		}
		in := e26FreePort(t)
		cfg["inbounds"] = []interface{}{map[string]interface{}{"type": "socks", "tag": "tun-in", "listen": "127.0.0.1", "listen_port": in}}
		e26Server(t, singbox, []string{"run", "--disable-color", "-c"}, cfg, in)
		return in
	}

	for _, c := range []struct {
		name, engine string
		direct       []string
		ipv6         string
		fakes        string
	}{
		{"a server run by xray", "xray", nil, enginecfg.IPv6Blocked, enginecfg.IPv4FakeRange},
		{"a server run by sing-box", "singbox", nil, enginecfg.IPv6Blocked, enginecfg.IPv4FakeRange},
		{"a program without VPN", "singbox", []string{filepath.Base(os.Args[0])}, enginecfg.IPv6Blocked, enginecfg.IPv4FakeRange},
		{"IPv6, a server run by xray", "xray", nil, enginecfg.IPv6Tunnel, enginecfg.IPv6FakeRange},
		{"IPv6, a server run by sing-box", "singbox", nil, enginecfg.IPv6Tunnel, enginecfg.IPv6FakeRange},
	} {
		t.Run(c.name, func(t *testing.T) {
			settingsMu.Lock()
			appSettings = defaultSettings()
			appSettings.FakeIPDisabled, appSettings.DirectApps, appSettings.IPv6Mode = false, c.direct, c.ipv6
			settingsMu.Unlock()

			fakes := netip.MustParsePrefix(c.fakes)
			first := connect(t, c.engine)
			old := netip.AddrPortFrom(askName(t, first, one, fakes.Addr().Is6()), uint16(port))
			if !fakes.Contains(old.Addr()) {
				t.Fatalf("%s is %s, not a placeholder", one, old.Addr())
			}
			if got, err := openSite(first, one, old); got != one {
				t.Fatalf("before the switch: %q, %v", got, err)
			}

			second := connect(t, c.engine)
			asked()
			refused := func(when string) {
				t.Helper()
				began := time.Now()
				if got, err := openSite(second, one, old); err == nil {
					t.Errorf("%s the old address opens %q", when, got)
				} else if took := time.Since(began); took > 2*time.Second {
					t.Errorf("%s the refusal took %s: %v", when, took, err)
				}
			}
			refused("after the switch")
			now := askName(t, second, two, fakes.Addr().Is6())
			refused("when another name has been asked for,")
			if names := asked(); len(names) > 0 {
				t.Errorf("the Direct DNS was asked for %v", names)
			}
			if got, err := openSite(second, two, netip.AddrPortFrom(now, uint16(port))); got != two {
				t.Errorf("the session's own address: %q, %v", got, err)
			}
		})
	}
}

// Every tunnel hands out another part of the placeholders than the one before.
func TestEveryTunnelHasItsOwnPlaceholders(t *testing.T) {
	last := tunSession().FakeIPPart
	for range 3 {
		now := tunSession().FakeIPPart
		if now != last+1 {
			t.Fatalf("part %d after %d", now, last)
		}
		last = now
	}
}

// fakeSite is an HTTPS site that answers with its name.
func fakeSite(t *testing.T, addr, name string) {
	t.Helper()
	certFile, keyFile, _ := e26SelfSigned(t, t.TempDir(), name)
	cert, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		t.Fatal(err)
	}
	l, err := tls.Listen("tcp", addr, &tls.Config{Certificates: []tls.Certificate{cert}})
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { io.WriteString(w, name) })}
	go srv.Serve(l)
	t.Cleanup(func() { srv.Close() })
}

// fakeDirectDNS answers A queries from hosts. asked returns the names asked for
// since it was last called.
func fakeDirectDNS(t *testing.T, hosts map[string]string) (port int, asked func() []string) {
	t.Helper()
	c, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	var mu sync.Mutex
	var names []string
	go func() {
		for b := make([]byte, 1500); ; {
			n, from, err := c.ReadFrom(b)
			if err != nil {
				return
			}
			var labels []string
			at := 12
			for at < n && b[at] != 0 {
				labels = append(labels, string(b[at+1:at+1+int(b[at])]))
				at += 1 + int(b[at])
			}
			name := strings.Join(labels, ".")
			mu.Lock()
			names = append(names, name)
			mu.Unlock()
			answer := slices.Concat(b[:2], []byte{0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0}, b[12:at+5],
				[]byte{0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 5, 0, 4}, netip.MustParseAddr(hosts[name]).AsSlice())
			c.WriteTo(answer, from)
		}
	}()
	return c.LocalAddr().(*net.UDPAddr).Port, func() []string {
		mu.Lock()
		defer mu.Unlock()
		out := names
		names = nil
		return out
	}
}

// dialThrough opens a connection to an address through a SOCKS listener.
func dialThrough(socks int, to netip.AddrPort) (net.Conn, error) {
	d := net.Dialer{Timeout: 5 * time.Second}
	c, err := d.DialContext(context.Background(), "tcp", "127.0.0.1:"+strconv.Itoa(socks))
	if err != nil {
		return nil, err
	}
	c.SetDeadline(time.Now().Add(10 * time.Second))
	kind := byte(1)
	if to.Addr().Is6() {
		kind = 4
	}
	hello := slices.Concat([]byte{5, 1, 0, 5, 1, 0, kind}, to.Addr().AsSlice(), binary.BigEndian.AppendUint16(nil, to.Port()))
	reply := make([]byte, 12)
	if _, err = c.Write(hello); err == nil {
		_, err = io.ReadFull(c, reply)
	}
	if err == nil && reply[3] != 0 {
		err = fmt.Errorf("refused, code %d", reply[3])
	}
	if err != nil {
		c.Close()
		return nil, err
	}
	return c, nil
}

// askName is a program's lookup, answered by the tunnel's DNS.
func askName(t *testing.T, socks int, name string, ipv6 bool) netip.Addr {
	t.Helper()
	c, err := dialThrough(socks, netip.MustParseAddrPort("172.19.0.2:53"))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	q := []byte{0, 7, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0}
	for _, label := range strings.Split(name, ".") {
		q = append(append(q, byte(len(label))), label...)
	}
	kind, size := byte(1), 4
	if ipv6 {
		kind, size = 28, 16
	}
	q = append(q, 0, 0, kind, 0, 1)
	var length [2]byte
	if _, err = c.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(q))), q...)); err == nil {
		_, err = io.ReadFull(c, length[:])
	}
	answer := make([]byte, binary.BigEndian.Uint16(length[:]))
	if err == nil {
		_, err = io.ReadFull(c, answer)
	}
	if err != nil || len(answer) < len(q)+size {
		t.Fatalf("lookup of %s: %v, %d bytes", name, err, len(answer))
	}
	addr, _ := netip.AddrFromSlice(answer[len(answer)-size:])
	return addr
}

// openSite opens https://name at an address the program was given for it.
func openSite(socks int, name string, at netip.AddrPort) (string, error) {
	c, err := dialThrough(socks, at)
	if err != nil {
		return "", err
	}
	defer c.Close()
	tc := tls.Client(c, &tls.Config{ServerName: name, InsecureSkipVerify: true})
	fmt.Fprintf(tc, "GET / HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n", name)
	resp, err := http.ReadResponse(bufio.NewReader(tc), nil)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	return string(b), err
}
