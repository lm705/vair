package engine

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"sync"
	"testing"
	"time"

	"vair/internal/enginecfg"
	"vair/internal/link"
	"vair/mobile/internal/check"
	"vair/mobile/internal/fetch"
	"vair/mobile/internal/phone"
	"vair/mobile/internal/server"
	"vair/mobile/internal/settings"
	"vair/mobile/internal/testworld"

	"github.com/sagernet/sing-box/log"
	"github.com/xtls/xray-core/app/proxyman"
	xlog "github.com/xtls/xray-core/common/log"
	"github.com/xtls/xray-core/core"
)

func testPhone(t *testing.T) (*phone.Phone, *testworld.Phone) {
	app := &testworld.Phone{}
	p := phone.New(app)
	p.SetNetwork(phone.Network{ID: 1, Name: "wlan0", Index: 7})
	t.Cleanup(func() {
		if t.Failed() {
			app.Mu.Lock()
			t.Log(strings.Join(app.Lines, "\n"))
			app.Mu.Unlock()
		}
	})
	return p, app
}

const uuid = "b831381d-6324-4d53-ad4f-8cda48b30811"

var links = map[string]string{
	"vless-reality": "vless://" + uuid + "@203.0.113.5:443?security=reality&sni=example.com&fp=chrome&pbk=SbVKOEMjK0sIlbwg4akyBg5mL5KZwwB-ed4eEE7YnRc&sid=6ba85179e30d4fc2&flow=xtls-rprx-vision&type=tcp#a",
	"vless-ws":      "vless://" + uuid + "@203.0.113.5:443?security=tls&sni=example.com&type=ws&path=%2Fws&host=example.com#a",
	"vless-xhttp":   "vless://" + uuid + "@203.0.113.5:443?security=tls&sni=example.com&type=xhttp&path=%2Fx#a",
	"trojan":        "trojan://secret@203.0.113.5:443?security=tls&sni=example.com#a",
	"ss":            "ss://YWVzLTI1Ni1nY206c2VjcmV0@203.0.113.5:8388#a",
	"hysteria2":     "hysteria2://secret@203.0.113.5:443?sni=example.com#a",
	"tuic":          "tuic://" + uuid + ":secret@203.0.113.5:443?sni=example.com&alpn=h3#a",
	"anytls":        "anytls://secret@203.0.113.5:443?sni=example.com#a",
	"wireguard":     "wireguard://YNXtAzepDqRv9H52osJVDQnznT5AM11eCC3ESpwSt04%3D@203.0.113.5:51820?publickey=Z1XXLsKYkYxuiYjJIkRvtIKFepCYHTgON%2BGwPq7SOV4%3D&address=10.0.0.2%2F32#a",
}

// usual is what a connection is to be when the user has set nothing.
var usual = Wish{Settings: settings.Settings{}.Full()}

// Nothing in a configuration may listen on the phone, go around the tunnel for
// a program's name or the server's address, or ask a resolver in the clear.
func TestNothingGoesAroundTheTunnel(t *testing.T) {
	for name, raw := range links {
		t.Run(name, func(t *testing.T) {
			n, err := server.Parse(raw)
			if err != nil {
				t.Fatal(err)
			}
			boxText, xrayText, err := configs(n, usual, false)
			if err != nil {
				t.Fatal(err)
			}
			if (xrayText != nil) != (enginecfg.EngineForNode(n) == "xray") {
				t.Fatalf("xray configuration: %v", xrayText != nil)
			}
			var x struct {
				Inbounds []any
				Log      struct{ Access string }
				Routing  struct{ Rules []map[string]any }
			}
			if xrayText != nil {
				if err := json.Unmarshal(xrayText, &x); err != nil {
					t.Fatal(err)
				}
				if len(x.Inbounds) != 0 || x.Log.Access != "none" {
					t.Errorf("xray listens or keeps an access log: %s", xrayText)
				}
				for _, r := range x.Routing.Rules {
					if r["outboundTag"] != "proxy" {
						t.Errorf("xray routes past the server: %v", r)
					}
				}
			}
			// sing-box asks for no protection of a socket tied to an address.
			if strings.Contains(string(boxText), "_bind_address") || !strings.Contains(string(boxText), `"auto_detect_interface":true`) {
				t.Errorf("a socket would go into the tunnel: %s", boxText)
			}
			var c struct {
				Inbounds []map[string]any
				Route    struct {
					Rules []map[string]any
					Final string
				}
				DNS struct {
					Servers, Rules []map[string]any
					Final          string
				}
			}
			if err := json.Unmarshal(boxText, &c); err != nil {
				t.Fatal(err)
			}
			if len(c.Inbounds) != 1 || c.Inbounds[0]["type"] != "tun" {
				t.Errorf("inbounds: %v", c.Inbounds)
			}
			if c.Route.Final != "proxy" || c.DNS.Final != "dns-remote" {
				t.Errorf("final: route %q, dns %q", c.Route.Final, c.DNS.Final)
			}
			for _, r := range c.Route.Rules {
				if r["outbound"] == "direct" && r["ip_is_private"] != true {
					t.Errorf("past the tunnel: %v", r)
				}
			}
			for _, s := range c.DNS.Servers {
				switch s["type"] {
				case "https", "fakeip", "local", "hosts":
				default:
					t.Errorf("DNS in the clear: %v", s)
				}
			}
			for _, r := range c.DNS.Rules {
				if r["server"] == "dns-direct" {
					t.Errorf("a name asked around the tunnel: %v", r)
				}
			}
		})
	}
}

// Both engines take the configurations made for them. The tunnel itself needs a
// phone, so it stops at the app's OpenTun, which comes last.
func TestTheEnginesTakeTheConfigurations(t *testing.T) {
	for name, raw := range links {
		t.Run(name, func(t *testing.T) {
			p, app := testPhone(t)
			n, err := server.Parse(raw)
			if err != nil {
				t.Fatal(err)
			}
			_, err = Start(p, n, usual, NewNames())
			if err == nil || !strings.Contains(err.Error(), "no tunnel in a test") {
				t.Fatalf("stopped before the tunnel: %v", err)
			}
			// The engine must ask for the very tunnel that already holds the
			// traffic, or the app would put up another one in its place.
			held, _ := json.Marshal(usual.Tunnel())
			if len(app.Tuns) != 1 || app.Tuns[0] != string(held) {
				t.Errorf("the engine asks for %s, the traffic is held by %s", app.Tuns, held)
			}
		})
	}
}

// Whether a silent connection is still there is asked of none, neither the server's nor
// one that goes around it.
func TestASilentConnectionIsLeftAlone(t *testing.T) {
	for name, raw := range links {
		n, err := server.Parse(raw)
		if err != nil {
			t.Fatal(err)
		}
		box, xray, err := configs(n, usual, true)
		if err != nil {
			t.Fatal(err)
		}
		var b struct {
			Outbounds []struct {
				Type, Tag string
				Quiet     bool `json:"disable_tcp_keep_alive"`
			}
		}
		if err := json.Unmarshal(box, &b); err != nil {
			t.Fatal(err)
		}
		for _, o := range b.Outbounds {
			if !o.Quiet && o.Type != xrayType {
				t.Errorf("%s: sing-box asks over %s", name, o.Tag)
			}
		}
		if xray == nil {
			continue
		}
		c, err := core.LoadConfig("json", bytes.NewReader(xray))
		if err != nil {
			t.Fatal(err)
		}
		for _, o := range c.Outbound {
			sender, err := o.SenderSettings.GetInstance()
			if err != nil {
				t.Fatal(err)
			}
			if set := sender.(*proxyman.SenderConfig).StreamSettings.GetSocketSettings(); set.GetTcpKeepAliveIdle() >= 0 {
				t.Errorf("%s: xray asks over %s", name, o.Tag)
			}
		}
	}
}

// The server's name goes to it in TLS, by xray. sing-box has no use for it.
func TestSingboxIsNotToldTheServersName(t *testing.T) {
	n, err := server.Parse("vless://" + uuid + "@203.0.113.5:443?security=tls&sni=vpn.example.com&type=ws&host=vpn.example.com#a")
	if err != nil {
		t.Fatal(err)
	}
	box, xray, err := configs(n, usual, false)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(box), "vpn.example.com") {
		t.Error("sing-box is told the server's name")
	}
	if !strings.Contains(string(xray), "203.0.113.5") {
		t.Error("xray is not told the address")
	}
}

// ─────────────── the way through both engines, for real ───────────────

const echoName = "echo.example.com"

// server is a VPN server on this machine: Shadowsocks in, and the name echoName
// is this machine to it, and to nobody else.
func serverHere(t *testing.T) (raw string) {
	raw, _ = serversHere(t)
	return raw
}

// serversHere is the same server over both engines: the second link is of
// Hysteria2, which sing-box speaks.
func serversHere(t *testing.T) (xray, singbox string) {
	s := testworld.Server{
		Addr: "127.0.0.1", Shadowsocks: testworld.FreePort(t), Hysteria2: testworld.FreePort(t),
		Name: echoName, IP: "127.0.0.1",
	}
	s.Run(t)
	return s.ShadowsocksLink("test"), s.Hysteria2Link("test")
}

// connect starts the engines with everything but the tunnel.
func connect(t *testing.T, raw string) (*Running, *testworld.Phone) {
	n, err := server.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	return connectWith(t, n, usual)
}

func connectWith(t *testing.T, n *link.Node, w Wish) (*Running, *testworld.Phone) {
	return connectAfter(t, n, w, NewNames())
}

// connectAfter goes on with the names of the connections before.
func connectAfter(t *testing.T, n *link.Node, w Wish, names *Names) (*Running, *testworld.Phone) {
	p, app := testPhone(t)
	box, xray, err := configs(n, w, false)
	if err != nil {
		t.Fatal(err)
	}
	var c map[string]any
	if err := json.Unmarshal(box, &c); err != nil {
		t.Fatal(err)
	}
	delete(c, "inbounds")
	box, _ = json.Marshal(c)
	tun := w.Tunnel()
	r, err := startWith(p, box, xray, &tun, names)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(r.Close)
	return r, app
}

func tcpEcho(r *Running, port int, size int) error { return tcpEchoOf(r, port, size, true) }

// tcpEchoOf says it is done with sending, or leaves that open.
func tcpEchoOf(r *Running, port int, size int, ends bool) error {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	c, err := r.Dial(ctx, "tcp", fmt.Sprintf("%s:%d", echoName, port))
	cancel() // the connection outlives the dialling's context
	if err != nil {
		return err
	}
	defer c.Close()
	time.AfterFunc(5*time.Second, func() { _ = c.Close() })
	want := bytes.Repeat([]byte("0123456789abcdef"), size/16)
	go func() {
		_, _ = c.Write(want)
		if ends {
			_ = c.(interface{ CloseWrite() error }).CloseWrite()
		}
	}()
	got := make([]byte, len(want))
	if _, err := io.ReadFull(c, got); err != nil || !bytes.Equal(got, want) {
		return fmt.Errorf("%d bytes did not come back: %v", len(want), err)
	}
	return nil
}

func udpEcho(r *Running, port, size int) error {
	c, err := r.Dial(context.Background(), "udp", fmt.Sprintf("%s:%d", echoName, port))
	if err != nil {
		return err
	}
	defer c.Close()
	want := bytes.Repeat([]byte("u"), size)
	if _, err := c.Write(want); err != nil {
		return err
	}
	_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
	b := make([]byte, 64<<10)
	n, err := c.Read(b)
	if err != nil || !bytes.Equal(b[:n], want) {
		return fmt.Errorf("%d bytes back of %d (%v)", n, size, err)
	}
	return nil
}

func TestTrafficGoesThroughBothEngines(t *testing.T) {
	r, p := connect(t, serverHere(t))
	port := testworld.Echo(t)
	for _, size := range []int{16, 1 << 20} {
		if err := tcpEcho(r, port, size); err != nil {
			t.Errorf("TCP, %d bytes: %v", size, err)
		}
	}
	for _, size := range []int{1, 1400} {
		if err := udpEcho(r, port, size); err != nil {
			t.Errorf("UDP, %d bytes: %v", size, err)
		}
	}
	if p.Protected.Load() == 0 {
		t.Error("the connection to the server was not kept out of the tunnel")
	}
}

// sing-box tells a platform's writer everything, the connections it opens
// included. The app gets the warnings and the errors.
func TestTheLogDoesNotListConnections(t *testing.T) {
	p, app := testPhone(t)
	current.Store(p)
	boxLog{p}.WriteMessage(log.LevelInfo, "inbound connection to example.com:443")
	boxLog{p}.WriteMessage(log.LevelDebug, "exchanged example.com")
	boxLog{p}.WriteMessage(log.LevelWarn, "\x1b[33mWARN\x1b[0m something is wrong with example.com")
	xrayLog{}.Handle(&xlog.AccessMessage{To: "example.com:443", Status: xlog.AccessAccepted})
	xrayLog{}.Handle(&xlog.GeneralMessage{Severity: xlog.Severity_Info, Content: "connecting to example.com"})
	if len(app.Lines) != 1 || app.Lines[0] != "warning sing-box: WARN something is wrong with (name)" {
		t.Errorf("%q", app.Lines)
	}
}

func TestANewNetworkGetsNewConnections(t *testing.T) {
	r, _ := connect(t, serverHere(t))
	tcp := testworld.Echo(t)
	old, err := r.Dial(context.Background(), "tcp", fmt.Sprintf("%s:%d", echoName, tcp))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := old.Write([]byte("x")); err != nil {
		t.Fatal(err)
	}
	if err := r.Renew(); err != nil {
		t.Fatal(err)
	}
	ended := make(chan struct{})
	go func() { _, _ = io.ReadAll(old); close(ended) }()
	select {
	case <-ended:
	case <-time.After(5 * time.Second):
		t.Error("a connection of the old network is still open")
	}
	if err := tcpEcho(r, tcp, 16); err != nil {
		t.Error(err)
	}
}

// A socket the system does not let past the tunnel must not be used.
func TestAnUnprotectedSocketIsNotUsed(t *testing.T) {
	r, p := connect(t, serverHere(t))
	tcp := testworld.Echo(t)
	p.Refuse.Store(true)
	if err := tcpEcho(r, tcp, 16); err == nil {
		t.Error("connected with a socket that is not protected")
	}
	p.Refuse.Store(false)
	if err := tcpEcho(r, tcp, 16); err != nil {
		t.Error(err)
	}
}

// What the apps send to a server that is not there is no sign of it: it only
// fills the engine's buffers.
func TestADeadServerIsNotTakenForAnUpload(t *testing.T) {
	for name, link := range map[string]string{
		"xray":     testworld.Server{Addr: "127.0.0.1", Shadowsocks: testworld.FreePort(t)}.ShadowsocksLink("dead"),
		"sing-box": testworld.Server{Addr: "127.0.0.1", Hysteria2: testworld.FreePort(t)}.Hysteria2Link("dead"),
	} {
		t.Run(name, func(t *testing.T) {
			r, _ := connect(t, link)
			ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
			defer cancel()
			for range 4 { // apps, each with something large to send
				c, err := r.Dial(ctx, "tcp", echoName+":9")
				if err != nil {
					continue
				}
				defer c.Close()
				go func() {
					for part := make([]byte, 16<<10); ; {
						r.pulse.Sent(1)
						r.pulse.Pushed.Add(int64(len(part))) // as the tracker does
						if _, err := c.Write(part); err != nil {
							return
						}
					}
				}()
			}
			if ms, err := r.Ask(ctx); err == nil {
				t.Errorf("answered in %d ms, with %d bytes sent", ms, r.pulse.Pushed.Load())
			}
		})
	}
}

func TestAskingThroughTheEngines(t *testing.T) {
	r, _ := connect(t, serverHere(t))
	good, bad := testworld.PageAt(t, "127.0.0.1", testworld.FreePort(t), 204), testworld.PageAt(t, "127.0.0.1", testworld.FreePort(t), 502)
	page := func(port int) string { return fmt.Sprintf("http://%s:%d/generate_204", echoName, port) }
	real := check.Pages
	defer func() { check.Pages = real }()
	for _, c := range []struct {
		name string
		urls []string
		ok   bool
	}{
		{"the first", []string{page(good), page(bad)}, true},
		{"the second", []string{page(bad), page(good)}, true},
		{"neither", []string{page(bad), page(testworld.FreePort(t))}, false},
	} {
		check.Pages = c.urls
		ms, err := r.Ask(context.Background())
		if (err == nil) != c.ok || c.ok && ms <= 0 {
			t.Errorf("%s: %d ms, %v", c.name, ms, err)
		}
	}
	// An app that is answered meanwhile speaks for the server.
	for _, n := range []int64{0, 10} {
		busy := testworld.PageThat(t, "127.0.0.1", testworld.FreePort(t), func() int { r.pulse.Received(n); return 502 })
		check.Pages = []string{page(busy)}
		if ms, err := r.Ask(context.Background()); (err == nil) != (n > 0) || ms != 0 {
			t.Errorf("an app has %d bytes: %d ms, %v", n, ms, err)
		}
	}
}

// Servers are measured beside a connection, many at once and on both engines,
// and the connection does not notice: neither its traffic, nor its log, nor the
// word of another network.
func TestProbesBesideAConnection(t *testing.T) {
	xray, singbox := serversHere(t)
	r, app := connect(t, xray)
	p := current.Load()
	page := testworld.PageAt(t, "127.0.0.1", testworld.FreePort(t), 204)
	real := check.Pages
	defer func() { check.Pages = real }()
	check.Pages = []string{fmt.Sprintf("http://%s:%d/generate_204", echoName, page)} // a name only the server knows
	tcp := testworld.Echo(t)
	nobody := fmt.Sprintf("ss://YWVzLTI1Ni1nY206c2VjcmV0@127.0.0.1:%d#nobody", testworld.FreePort(t))
	var all sync.WaitGroup
	before := app.Protected.Load()
	for range 4 {
		for raw, works := range map[string]bool{xray: true, singbox: true, nobody: false} {
			all.Go(func() {
				n, err := server.Parse(raw)
				if err != nil {
					t.Error(err)
					return
				}
				var ms int64
				err = Probe(p, n, usual, func(through fetch.Dial) (err error) {
					ms, err = check.Delay(context.Background(), through)
					return err
				})
				if (err == nil) != works || works != (ms > 0) {
					t.Errorf("%s: %d ms, %v", raw, ms, err)
				}
			})
		}
	}
	all.Go(func() {
		for range 5 {
			if err := tcpEcho(r, tcp, 1<<16); err != nil {
				t.Errorf("the connection: %v", err)
			}
		}
	})
	all.Wait()
	if app.Protected.Load() == before {
		t.Error("the tests' sockets were not kept out of the tunnel")
	}
	if probes.Load() != 0 {
		t.Error("tests left over")
	}
	app.Mu.Lock()
	app.Lines = nil
	app.Mu.Unlock()
	xlog.Record(&xlog.GeneralMessage{Severity: xlog.Severity_Warning, Content: "of the connection"})
	app.Mu.Lock()
	lines := strings.Join(app.Lines, "\n")
	app.Mu.Unlock()
	if !strings.Contains(lines, "of the connection") {
		t.Errorf("the connection's log is lost: %q", lines)
	}
}

// Every protocol has a configuration to test it with, which listens nowhere.
func TestProbeConfigurations(t *testing.T) {
	for name, raw := range links {
		n, err := server.Parse(raw)
		if err != nil {
			t.Fatal(err)
		}
		config, xray, err := probeConfig(n, usual)
		if err != nil || xray != (enginecfg.EngineForNode(n) == "xray") {
			t.Errorf("%s: %v", name, err)
			continue
		}
		if strings.Contains(string(config), "inbounds") || strings.Contains(string(config), `"listen"`) {
			t.Errorf("%s listens: %s", name, config)
		}
		// The phone keeps no socket out of the tunnel, so none may be used, and
		// each has to be asked about.
		p, app := testPhone(t)
		app.Refuse.Store(true)
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		go func() {
			for ctx.Err() == nil && app.Protected.Load() == 0 {
				time.Sleep(5 * time.Millisecond)
			}
			cancel()
		}()
		if err := Probe(p, n, usual, func(through fetch.Dial) error { _, err := check.Delay(ctx, through); return err }); err == nil || strings.Contains(err.Error(), "sing-box:") || strings.Contains(err.Error(), "xray:") {
			t.Errorf("%s: %v", name, err)
		}
		cancel()
		if app.Protected.Load() == 0 {
			t.Errorf("%s: its socket would go into the tunnel", name)
		}
	}
}

func TestVersion(t *testing.T) {
	if !strings.HasPrefix(Version(), "xray 26.") {
		t.Error(Version())
	}
}
