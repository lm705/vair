package core

import (
	"bufio"
	"crypto/ecdh"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// The servers before a permanent exit are changed under open connections, by hand and
// when they have stopped answering. Real engines on loopback.

// roadStand has three servers to begin with, each behind a gate that can swallow
// everything, and an exit of every kind. The exits are at addresses that lead
// somewhere only from behind the first servers: whatever goes to one of them past
// these goes nowhere.
type roadStand struct {
	entries []string // links: VLESS over WebSocket, Hysteria2, VLESS with vision
	gates   []*atomic.Bool
	exits   map[string]string
	first   int // the port of the first of them, which has other addresses too

	// The questions a resolver behind the first servers has been asked.
	https, plain atomic.Int32
	speaksDoH    atomic.Bool
}

const roadSite = "http://1.1.1.1" // to every exit it is the test's own page

func newRoadStand(t *testing.T) *roadStand {
	t.Helper()
	xray, singbox := e26Engines(t)
	if xray == "" || singbox == "" {
		t.Skip("xray / sing-box not in bin/ (scripts/download-engines.*) and VAIR_TEST_XRAY / VAIR_TEST_SINGBOX unset")
	}
	useDatabasesBeside(t, xray)
	st := &roadStand{}
	page := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/stream":
		case "/dns-query":
			st.https.Add(1)
			if !st.speaksDoH.Load() {
				http.NotFound(w, r)
				return
			}
			q, _ := io.ReadAll(r.Body)
			w.Write(answerA(q, [4]byte{10, 77, 0, 1})) //nolint:errcheck
			return
		default:
			fmt.Fprint(w, "the page")
			return
		}
		for i := 0; ; i++ {
			if _, err := fmt.Fprintln(w, i, strings.Repeat("x", 1000)); err != nil {
				return
			}
			w.(http.Flusher).Flush()
			select {
			case <-r.Context().Done():
				return
			case <-time.After(50 * time.Millisecond):
			}
		}
	}))
	t.Cleanup(func() { page.CloseClientConnections(); page.Close() })
	pagePort := page.Listener.Addr().(*net.TCPAddr).Port
	dns, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { dns.Close() })
	go func() {
		for {
			c, err := dns.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				for {
					head := make([]byte, 2)
					if _, err := io.ReadFull(c, head); err != nil {
						return
					}
					q := make([]byte, binary.BigEndian.Uint16(head))
					if _, err := io.ReadFull(c, q); err != nil {
						return
					}
					st.plain.Add(1)
					a := answerA(q, [4]byte{10, 77, 0, 1})
					c.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(a))), a...)) //nolint:errcheck
				}
			}()
		}
	}()

	type m = map[string]interface{}
	type l = []interface{}
	cert, key, pin := e26SelfSigned(t, t.TempDir(), "elsewhere.test")
	tls := func(alpn string) m {
		return m{"enabled": true, "alpn": l{alpn}, "certificate_path": cert, "key_path": key}
	}
	public := func(priv string) string {
		b, _ := base64.StdEncoding.DecodeString(priv)
		k, err := ecdh.X25519().NewPrivateKey(b)
		if err != nil {
			t.Fatal(err)
		}
		return base64.StdEncoding.EncodeToString(k.PublicKey().Bytes())
	}
	serverKey := base64.StdEncoding.EncodeToString([]byte("0123456789abcdef0123456789abcdef"))

	// The exits.
	var port [7]int
	for i := range port {
		port[i] = e26FreePort(t)
	}
	e26Server(t, singbox, []string{"run", "--disable-color", "-c"}, m{
		"log": m{"level": "warn"},
		"inbounds": l{
			m{"tag": "a", "type": "hysteria2", "listen": "127.0.0.1", "listen_port": port[0], "users": l{m{"password": "p"}}, "tls": tls("h3")},
			m{"tag": "b", "type": "tuic", "listen": "127.0.0.1", "listen_port": port[1], "users": l{m{"uuid": e26UUID, "password": "p"}}, "tls": tls("h3")},
			m{"tag": "c", "type": "hysteria", "listen": "127.0.0.1", "listen_port": port[2], "up_mbps": 100, "down_mbps": 100,
				"users": l{m{"auth_str": "p"}}, "tls": tls("hysteria")},
			m{"type": "socks", "listen": "127.0.0.1", "listen_port": port[6]},
		},
		"endpoints": l{m{"type": "wireguard", "tag": "d", "address": l{"10.9.0.1/24"}, "private_key": serverKey, "listen_port": port[3],
			"peers": l{m{"public_key": public(wgPriv), "allowed_ips": l{"10.9.0.2/32"}}}}},
		"outbounds": l{m{"type": "direct"}},
		"route": m{"rules": l{m{"inbound": l{"a", "b", "c", "d"}, "action": "route-options",
			"override_address": "127.0.0.1", "override_port": pagePort}}},
	}, port[6])
	local := l{m{"action": "allow", "ip": l{"127.0.0.0/8"}}}
	e26Server(t, xray, []string{"run", "-c"}, m{
		"log": m{"loglevel": "warning"},
		"inbounds": l{
			m{"listen": "127.0.0.1", "port": port[4], "protocol": "hysteria", "settings": m{"version": 2, "clients": l{m{"auth": "p"}}},
				"streamSettings": m{"network": "hysteria", "hysteriaSettings": m{"version": 2}, "security": "tls",
					"tlsSettings": m{"alpn": l{"h3"}, "certificates": l{m{"certificateFile": cert, "keyFile": key}}}}},
			m{"listen": "127.0.0.1", "port": port[5], "protocol": "wireguard", "settings": m{"secretKey": serverKey, "noKernelTun": true,
				"address": l{"10.9.0.1/24"}, "peers": l{m{"publicKey": public(wgPriv), "allowedIPs": l{"10.9.0.2/32"}}}}},
		},
		"outbounds": l{m{"protocol": "freedom", "settings": m{"redirect": "127.0.0.1:" + strconv.Itoa(pagePort), "finalRules": local}}},
	})
	at := func(i int) string { return "10.77.0.1:" + strconv.Itoa(port[i]) }
	st.exits = map[string]string{
		"Hysteria2 (sing-box)": "hysteria2://p@" + at(0) + "?sni=elsewhere.test&insecure=1#Exit",
		"TUIC":                 "tuic://" + e26UUID + ":p@" + at(1) + "?sni=elsewhere.test&alpn=h3&allow_insecure=1#Exit",
		"Hysteria":             "hysteria://" + at(2) + "?auth=p&peer=elsewhere.test&insecure=1&upmbps=100&downmbps=100&alpn=hysteria#Exit",
		"WireGuard (sing-box)": "wireguard://" + url.QueryEscape(wgPriv) + "@" + at(3) + "?publickey=" + url.QueryEscape(public(serverKey)) + "&address=10.9.0.2/32&mtu=1280#Exit",
		"Hysteria2 (xray)":     "hysteria2://p@" + at(4) + "?sni=elsewhere.test&insecure=1#Exit",
		"WireGuard (xray)":     "wireguard://" + url.QueryEscape(wgPriv) + "@" + at(5) + "?publickey=" + url.QueryEscape(public(serverKey)) + "&address=10.9.0.2/32&mtu=1280#Exit",
		"Hysteria2 on xray":    "hysteria2://p@" + at(0) + "?sni=elsewhere.test&pinSHA256=" + pin + "#Exit",
	}
	st.first = port[0]

	// The servers before them.
	ws, vision, hy := e26FreePort(t), e26FreePort(t), e26FreePort(t)
	home := l{m{"tag": "dns", "protocol": "freedom", "settings": m{"redirect": dns.Addr().String(), "finalRules": local}}}
	rules := l{m{"type": "field", "port": "53", "outboundTag": "dns"}}
	for i, p := range port[:6] {
		tag := "home" + strconv.Itoa(i)
		home = append(home, m{"tag": tag, "protocol": "freedom", "settings": m{"redirect": "127.0.0.1:" + strconv.Itoa(p), "finalRules": local}})
		rules = append(rules, m{"type": "field", "ip": l{"10.77.0.1"}, "port": strconv.Itoa(p), "outboundTag": tag})
	}
	rules = append(rules, m{"type": "field", "ip": l{"10.77.0.2", "fd77::1"}, "outboundTag": "home0"})
	e26Server(t, xray, []string{"run", "-c"}, m{
		"log": m{"loglevel": "warning"},
		"inbounds": l{
			m{"listen": "127.0.0.1", "port": ws, "protocol": "vless", "settings": m{"clients": l{m{"id": e26UUID}}, "decryption": "none"},
				"streamSettings": m{"network": "ws", "wsSettings": m{"path": "/ws"}}},
			m{"listen": "127.0.0.1", "port": vision, "protocol": "vless",
				"settings": m{"clients": l{m{"id": e26UUID, "flow": "xtls-rprx-vision"}}, "decryption": "none"},
				"streamSettings": m{"network": "tcp", "security": "tls",
					"tlsSettings": m{"certificates": l{m{"certificateFile": cert, "keyFile": key}}}}},
		},
		"outbounds": append(l{m{"tag": "page", "protocol": "freedom", "settings": m{"redirect": "127.0.0.1:" + strconv.Itoa(pagePort), "finalRules": local}}}, home...),
		"routing":   m{"rules": rules},
	}, ws, vision)
	ready := e26FreePort(t)
	e26Server(t, singbox, []string{"run", "--disable-color", "-c"}, m{
		"log": m{"level": "warn"},
		"inbounds": l{m{"type": "hysteria2", "listen": "127.0.0.1", "listen_port": hy, "users": l{m{"password": "p"}}, "tls": tls("h3")},
			m{"type": "socks", "listen": "127.0.0.1", "listen_port": ready}},
		"outbounds": l{m{"type": "direct"}},
		"route": m{"rules": l{
			m{"ip_cidr": l{"10.77.0.2/32", "fd77::/16"}, "action": "route-options", "override_address": "127.0.0.1", "override_port": port[0]},
			m{"ip_cidr": l{"10.77.0.1/32"}, "action": "route-options", "override_address": "127.0.0.1"},
			m{"ip_cidr": l{"1.1.1.1/32"}, "action": "route-options", "override_address": "127.0.0.1", "override_port": pagePort},
		}},
	}, ready)
	for i, to := range []int{ws, hy, vision} {
		silent := &atomic.Bool{}
		st.gates = append(st.gates, silent)
		var in int
		if i == 1 {
			in = udpGate(t, to, silent)
		} else {
			in = tcpGate(t, to, silent)
		}
		st.entries = append(st.entries, []string{
			"vless://" + e26UUID + "@127.0.0.1:" + strconv.Itoa(in) + "?type=ws&path=%2Fws#WS",
			"hysteria2://p@127.0.0.1:" + strconv.Itoa(in) + "?sni=elsewhere.test&insecure=1#Hy",
			"vless://" + e26UUID + "@127.0.0.1:" + strconv.Itoa(in) + "?type=tcp&security=tls&sni=elsewhere.test&flow=xtls-rprx-vision&pcs=" + pin + "#Vision",
		}[i])
	}

	withFakeEngines(t, append(append([]string{}, st.entries...), st.exits["Hysteria2 (sing-box)"])...)
	withProbeURL(t, roadSite+"/generate_204")
	e26UseEngines(t, xray, singbox)
	return st
}

func tcpGate(t *testing.T, to int, silent *atomic.Bool) (port int) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			in, err := ln.Accept()
			if err != nil {
				return
			}
			out, err := net.Dial("tcp", "127.0.0.1:"+strconv.Itoa(to))
			if err != nil {
				in.Close()
				continue
			}
			pass := func(from, to net.Conn) {
				buf := make([]byte, 64<<10)
				for {
					n, err := from.Read(buf)
					if err != nil {
						if !silent.Load() {
							to.Close()
						}
						return
					}
					if !silent.Load() {
						to.Write(buf[:n]) //nolint:errcheck
					}
				}
			}
			go pass(in, out)
			go pass(out, in)
		}
	}()
	return ln.Addr().(*net.TCPAddr).Port
}

func udpGate(t *testing.T, to int, silent *atomic.Bool) (port int) {
	front, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { front.Close() })
	go func() {
		clients := map[string]*net.UDPConn{}
		buf := make([]byte, 64<<10)
		for {
			n, from, err := front.ReadFromUDP(buf)
			if err != nil {
				if strings.Contains(err.Error(), "closed") {
					return
				}
				continue
			}
			c := clients[from.String()]
			if c == nil {
				if c, err = net.DialUDP("udp", nil, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: to}); err != nil {
					continue
				}
				t.Cleanup(func() { c.Close() })
				clients[from.String()] = c
				go func() {
					buf := make([]byte, 64<<10)
					for {
						n, err := c.Read(buf)
						if err != nil {
							return
						}
						if !silent.Load() {
							front.WriteToUDP(buf[:n], from) //nolint:errcheck
						}
					}
				}()
			}
			if !silent.Load() {
				c.Write(buf[:n]) //nolint:errcheck
			}
		}
	}()
	return front.LocalAddr().(*net.UDPAddr).Port
}

// roadWatch reads the page's stream over the connection that is up, a line every 50 ms,
// and times its pauses.
type roadWatch struct {
	last, longest atomic.Int64 // sinceStart, and the longest pause since the last look
	lines         atomic.Int64
	ended         atomic.Bool
}

func watchRoad(t *testing.T) *roadWatch {
	t.Helper()
	proxy, _ := url.Parse("http://127.0.0.1:" + strconv.Itoa(state.conn.snap().HTTPPort))
	resp, err := (&http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(proxy)}}).Get(roadSite + "/stream")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { resp.Body.Close() })
	w := &roadWatch{}
	w.last.Store(int64(sinceStart()))
	go func() {
		r := bufio.NewReader(resp.Body)
		for want := 0; ; want++ {
			s, err := r.ReadString('\n')
			if n, _, _ := strings.Cut(s, " "); err != nil || n != strconv.Itoa(want) {
				w.ended.Store(true)
				return
			}
			now := int64(sinceStart())
			w.longest.Store(max(w.longest.Load(), now-w.last.Swap(now)))
			w.lines.Add(1)
		}
	}()
	return w
}

// goesOn waits for a second's worth of lines and returns the longest pause since it was
// last called.
func (w *roadWatch) goesOn(t *testing.T, what string) time.Duration {
	t.Helper()
	n := w.lines.Load()
	waitUntil(t, what+": the open connection goes on", 30*time.Second, func() bool { return w.lines.Load() > n+20 || w.ended.Load() })
	if w.ended.Load() {
		t.Fatalf("%s: the open connection has ended", what)
	}
	return time.Duration(w.longest.Swap(0)).Round(time.Millisecond)
}

// everyExit has these tests go over every kind of exit; without it they take one for
// each engine that can be at the end.
var everyExit = os.Getenv("VAIR_TEST_EVERY_EXIT") != ""

func TestTheServersBeforeAPermanentExitChangeLive(t *testing.T) {
	st := newRoadStand(t)
	for name, exit := range st.exits {
		if !everyExit && name != "WireGuard (sing-box)" && name != "Hysteria2 on xray" {
			continue
		}
		t.Run(name, func(t *testing.T) {
			settingsMu.Lock()
			appSettings.PermanentExit = exit
			settingsMu.Unlock()
			for _, g := range st.gates {
				g.Store(false)
			}
			if !connectNow(plan(t, ModeProxy, 0)) {
				t.Fatal(state.conn.snap().ErrMsg)
			}
			defer stopConnection("")
			before := state.conn.snap()
			if before.EntryName != "WS → Exit" || before.Exit != "Exit" || before.ConnRaw != st.entries[0] || len(before.ChainRaws) != 0 {
				t.Errorf("state: %+v", before)
			}
			leg := state.conn.legsNow().present()
			first := leg.road.has()
			w := watchRoad(t)
			w.goesOn(t, "at the beginning")

			// By hand.
			p := picked(t, 1)
			begun := time.Now()
			if !connectNow(p) {
				t.Fatalf("not moved: %v, %+v", p.kept, state.conn.snap())
			}
			took := time.Since(begun).Round(time.Millisecond)
			cs := state.conn.snap()
			if cs.ConnRaw != st.entries[1] || cs.Session == before.Session || cs.Checking || cs.HTTPPort != before.HTTPPort {
				t.Errorf("state: %+v", cs)
			}
			if state.conn.legsNow().present() != leg {
				t.Error("the exit has another engine")
			}
			t.Logf("by hand after %s, the pause was %s", took, w.goesOn(t, "changed by hand"))
			waitUntil(t, "the first server's engine is stopped", 5*time.Second, first.stopped)

			// The server is silent, and another is found.
			st.gates[1].Store(true)
			next := picked(t, 2)
			next.standby = true
			begun = time.Now()
			if err := next.startBeside(t.Context(), state.conn); err != nil {
				t.Fatal(err)
			}
			took = time.Since(begun).Round(time.Millisecond)
			t.Logf("silent: another answers after %s, the pause was %s", took, w.goesOn(t, "with another server tried"))
			if !connectNow(next) {
				t.Fatalf("not moved: %v, %+v", next.kept, state.conn.snap())
			}
			w.goesOn(t, "changed")
			if cs := state.conn.snap(); cs.ConnRaw != st.entries[2] || cs.EntryName != "Vision → Exit" {
				t.Errorf("state: %+v", cs)
			}

			if name != "TUIC" {
				return // it is the same for each of them, and takes its time
			}
			// One that does not answer changes nothing.
			dead := picked(t, 1)
			if connectNow(dead) || dead.kept == nil {
				t.Errorf("moved to a silent server: %+v", state.conn.snap())
			}
			if cs := state.conn.snap(); cs.ConnRaw != st.entries[2] || cs.Status != ConnConnected {
				t.Errorf("state: %+v", cs)
			}
			w.goesOn(t, "after a server that does not answer")
			resp, err := (&http.Client{Transport: makeSharedTransport(cs.HTTPPort, "", ""), Timeout: 5 * time.Second}).Get(roadSite + "/")
			if err != nil {
				t.Fatal(err)
			}
			if b, _ := io.ReadAll(resp.Body); string(b) != "the page" {
				t.Errorf("a new connection: %q", b)
			}
			resp.Body.Close()
		})
	}
}

// AUTO finds another way to the exit when a server stops answering, and keeps the
// connection when none is left.
func TestAutoFindsAnotherWayToTheExitLive(t *testing.T) {
	for _, kind := range []string{"Hysteria2 (sing-box)", "WireGuard (sing-box)"} {
		if !everyExit && kind != "Hysteria2 (sing-box)" {
			continue
		}
		t.Run(kind, func(t *testing.T) { autoFindsAnotherWay(t, kind) })
	}
}

func autoFindsAnotherWay(t *testing.T, kind string) {
	st := newRoadStand(t)
	settingsMu.Lock()
	s := &appSettings
	s.PermanentExit = st.exits[kind]
	s.AutoConnect, s.AutoTabs, s.AutoMode, s.AutoRankMode = true, []string{"connect-t"}, "proxy", rankByDelay
	s.AutoFailThreshold, s.AutoMaxLatencyMs, s.AutoMinDwellSec = 2, 0, intp(0)
	settingsMu.Unlock()
	state.mu.Lock()
	tabs := state.tabs
	state.tabs = append(tabs[:len(tabs):len(tabs)], Tab{ID: "connect-t", Name: "t"})
	state.mu.Unlock()
	withNetwork(t, func() bool { return true })
	for i := range 3 {
		e, _ := memEntry("connect-t", i)
		e.PingStatus, e.Delay = StatusOK, int64(10*(i+1))
	}
	if !connectNow(plan(t, ModeProxy, 0)) {
		t.Fatal(state.conn.snap().ErrMsg)
	}
	autoWant.Store(true)
	over, done := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(done)
		sup := newAutoSupervisor()
		defer sup.callOff()
		for {
			select {
			case <-over:
				return
			default:
				sup.wait()
				sup.round()
			}
		}
	}()
	defer func() {
		close(over)
		<-done
		stopConnection("")
		state.mu.Lock()
		state.tabs = tabs
		state.mu.Unlock()
		(&autoPauses{}).publish()
		autoLiveRtt.Store(0)
	}()
	on := func() string { return state.conn.snap().ConnRaw }
	leg := state.conn.legsNow().present()
	w := watchRoad(t)
	time.Sleep(3500 * time.Millisecond) // it is a stream by then
	w.goesOn(t, "at the beginning")

	for _, i := range []int{0, 1} {
		vlog("info", "=== silent %d", i)
		st.gates[i].Store(true)
		waitUntil(t, "another server is in use", 30*time.Second, func() bool { return on() != st.entries[i] || w.ended.Load() })
		time.Sleep(3500 * time.Millisecond)
		t.Logf("server %d silent: the pause was %s", i, w.goesOn(t, "a silent server"))
	}
	if on() != st.entries[2] {
		t.Errorf("on %+v", state.conn.snap())
	}
	st.gates[2].Store(true)
	waitUntil(t, "nobody answers", 60*time.Second, func() bool { return state.conn.snap().NoAnswer })
	st.gates[0].Store(false)
	t.Logf("nobody answered: the pause was %s", w.goesOn(t, "a server is back"))
	waitUntil(t, "it is in use", 60*time.Second, func() bool { return on() == st.entries[0] })
	if cs := state.conn.snap(); cs.Status != ConnConnected || state.conn.legsNow().present() != leg {
		t.Errorf("another connection: %+v", cs)
	}
}

// The exit's name is asked for over the servers before it, and a test of the whole
// list does not go to it.
func TestNobodyIsToldOfTheExitLive(t *testing.T) {
	st := newRoadStand(t)
	forgetServerIPs(t)
	was := bootstrapDoHURL
	bootstrapDoHURL = func(server string) string { return "http://" + server + "/dns-query" }
	t.Cleanup(func() { bootstrapDoHURL = was })
	for _, c := range []struct {
		dns          string
		speaksDoH    bool
		https, plain int32
	}{
		{"9.9.9.9", true, 1, 0},
		{"203.0.113.53", false, 1, 1},
		{"192.168.1.1", true, 1, 0}, // nobody there for the first server
	} {
		t.Run(c.dns, func(t *testing.T) {
			forgetServerIPs(t)
			settingsMu.Lock()
			appSettings.PermanentExit = strings.Replace(st.exits["Hysteria2 (sing-box)"], "10.77.0.1", "exit.example.com", 1)
			appSettings.BootstrapDNS = c.dns
			settingsMu.Unlock()
			st.https.Store(0)
			st.plain.Store(0)
			st.speaksDoH.Store(c.speaksDoH)
			if !connectNow(plan(t, ModeProxy, 0)) {
				t.Fatal(state.conn.snap().ErrMsg)
			}
			defer stopConnection("")
			// Another server, and the name is not asked for again.
			if !connectNow(picked(t, 1)) {
				t.Fatalf("not moved: %+v", state.conn.snap())
			}
			if https, plain := st.https.Load(), st.plain.Load(); https != c.https || plain != c.plain {
				t.Errorf("asked %d times over HTTPS and %d in plain DNS, want %d and %d", https, plain, c.https, c.plain)
			}
		})
	}
}

// UDP goes to port 443 too, which xray's Vision refuses unless it is told not to; to an
// IPv6 address; and to a server that changes its port on the way.
func TestTheRoadGoesToEveryAddressLive(t *testing.T) {
	st := newRoadStand(t)
	for what, server := range map[string]string{
		"port 443":      "10.77.0.2:443",
		"IPv6":          "[fd77::1]:443",
		"changing port": "10.77.0.2:30000-30100",
	} {
		for _, exit := range []string{"Hysteria2 (sing-box)", "Hysteria2 on xray"} {
			if !everyExit && exit != "Hysteria2 (sing-box)" && what != "port 443" {
				continue
			}
			t.Run(what+", "+exit, func(t *testing.T) {
				settingsMu.Lock()
				appSettings.PermanentExit = strings.Replace(st.exits[exit], "10.77.0.1:"+strconv.Itoa(st.first), server, 1)
				settingsMu.Unlock()
				if !connectNow(plan(t, ModeProxy, 2)) {
					t.Fatal(state.conn.snap().ErrMsg)
				}
				defer stopConnection("")
				w := watchRoad(t)
				w.goesOn(t, "at the beginning")
				for _, row := range []int{1, 0} {
					if !connectNow(picked(t, row)) {
						t.Fatalf("not moved: %+v", state.conn.snap())
					}
					w.goesOn(t, "changed by hand")
				}
			})
		}
	}
}
