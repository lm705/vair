package core

import (
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"net"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"vair/internal/link"
)

func spareNow() *spareLeg {
	spare.Lock()
	defer spare.Unlock()
	return spare.now
}

func withSpare(t *testing.T, raws ...string) {
	t.Helper()
	withFakeEngines(t, raws...)
	t.Cleanup(func() { dropSpare(nil) })
	if !connectNow(plan(t, ModeProxy, 0)) {
		t.Fatal(state.conn.snap().ErrMsg)
	}
	waitUntil(t, "nothing drops one any more", time.Second, func() bool { return !state.conn.snap().Checking })
	time.Sleep(20 * time.Millisecond)
}

// A click takes the engine that was started for that server, and no other.
func TestAnEngineStartedInAdvance(t *testing.T) {
	withSpare(t, fakeLink(fakeWorks, "first"), fakeLink(fakeSecond, "second"), fakeLink(fakeSilent, "silent"))
	plan(t, ModeProxy, 2).startSpare(state.conn)
	other := spareNow()
	if other == nil || other.leg == nil {
		t.Fatal("not started")
	}
	if n := other.leg.counter.ServerDown.Load(); n != 0 || state.conn.snap().EntryName != "first" || state.conn.snap().Next != "" {
		t.Errorf("the connection is touched: %+v", state.conn.snap())
	}

	plan(t, ModeProxy, 1).startSpare(state.conn)
	s := spareNow()
	if s == nil || s == other || s.leg == nil {
		t.Fatal("the next one is not started")
	}
	waitUntil(t, "the one before is stopped", time.Second, other.leg.stopped)
	plan(t, ModeProxy, 1).startSpare(state.conn)
	if spareNow() != s {
		t.Error("the same one is started twice")
	}
	engine := s.leg.engines[0]
	if !connectNow(picked(t, 1)) {
		t.Fatal(state.conn.snap().ErrMsg)
	}
	if got := state.conn.legs.present(); got != s.leg || got.engines[0] != engine || got.stopped() {
		t.Error("the change did not take it")
	}
	if got := serverNow(t); got != fakeSecond || spareNow() != nil {
		t.Errorf("a new connection goes to %q", got)
	}
	if cs := state.conn.snap(); ownProxyURL(cs) == nil || cs.SrcFetchPort != s.ports.srcFetch {
		t.Error("Vair's own requests have no port in it")
	}
}

func TestAnEngineStartedInAdvanceForSomethingElse(t *testing.T) {
	withSpare(t, fakeLink(fakeWorks, "first"), fakeLink(fakeSecond, "second"))
	start := func() *spareLeg {
		plan(t, ModeProxy, 1).startSpare(state.conn)
		s := spareNow()
		if s == nil || s.leg == nil {
			t.Fatal("not started")
		}
		return s
	}

	// The settings have changed since.
	s := start()
	settingsMu.Lock()
	prev := appSettings.DirectDomains
	appSettings.DirectDomains = []string{"changed.example"}
	settingsMu.Unlock()
	t.Cleanup(func() { settingsMu.Lock(); appSettings.DirectDomains = prev; settingsMu.Unlock() })
	if p := plan(t, ModeProxy, 1); p.takeSpare(context.Background(), p.spareSession(state.conn.legs), false) != nil {
		t.Error("an engine with the settings of before is taken")
	}
	waitUntil(t, "it is stopped", time.Second, s.leg.stopped)

	// It has ended meanwhile.
	s = start()
	s.leg.engines[0].stop()
	<-s.leg.engines[0].gone
	if p := plan(t, ModeProxy, 1); p.takeSpare(context.Background(), p.spareSession(state.conn.legs), false) != nil {
		t.Error("an engine that has ended is taken")
	}

	// Nobody clicks.
	s = start()
	s.end.Reset(0)
	waitUntil(t, "it is stopped", time.Second, s.leg.stopped)
	if spareNow() != nil {
		t.Error("it is still offered")
	}
	s = start()
	Disconnect()
	waitUntil(t, "a disconnect ends it too", 2*time.Second, s.leg.stopped)
}

// What is not started in advance: anything that would have to ask somebody first, or
// may speak by itself.
func TestWhatIsNotStartedInAdvance(t *testing.T) {
	key := base64.StdEncoding.EncodeToString(make([]byte, 32))
	withSpare(t, fakeLink(fakeWorks, "first"),
		"trojan://secret@never-asked.example.com:443#name",
		"wireguard://"+url.PathEscape(key)+"@192.0.2.1:51820?publickey="+url.QueryEscape(key)+"&address=10.0.0.2/32#wg")
	for row, name := range map[int]string{0: "the server in use", 1: "one whose name is not known", 2: "WireGuard"} {
		if plan(t, ModeProxy, row).startSpare(state.conn); spareNow() != nil {
			t.Errorf("%s: started", name)
			dropSpare(nil)
		}
	}
	serverIPCache.Lock()
	serverIPCache.m["never-asked.example.com"] = serverIPs{ips: []net.IP{net.ParseIP("192.0.2.7")}, at: time.Now().Add(-10 * time.Minute)}
	serverIPCache.Unlock()
	t.Cleanup(func() {
		serverIPCache.Lock()
		delete(serverIPCache.m, "never-asked.example.com")
		serverIPCache.Unlock()
	})
	if plan(t, ModeProxy, 1).startSpare(state.conn); spareNow() == nil {
		t.Error("one whose name has been looked up: not started")
	}
	stopConnection("")
	dropSpare(nil)
	if plan(t, ModeProxy, 1).startSpare(state.conn); spareNow() != nil {
		t.Error("started without a connection")
	}
}

// An engine says nothing to its server, or to a resolver, before a connection goes
// through it. The same servers are then asked, to see that they would have been heard.
func TestNothingIsSentBeforeTheClickLive(t *testing.T) {
	xray, singbox := e26Engines(t)
	if xray == "" || singbox == "" {
		t.Skip("the engines are not in bin/ (scripts/download-engines.*)")
	}
	useDatabasesBeside(t, xray)
	e26UseEngines(t, xray, singbox)
	secret, _ := ecdh.X25519().GenerateKey(rand.Reader)
	server, _ := ecdh.X25519().GenerateKey(rand.Reader)
	key, public := base64.StdEncoding.EncodeToString(secret.Bytes()), base64.StdEncoding.EncodeToString(server.PublicKey().Bytes())
	const id = e26UUID
	links := map[string]string{
		"vless tls":      "vless://" + id + "@HOST?type=tcp&security=tls&sni=a.example&flow=xtls-rprx-vision",
		"vless reality":  "vless://" + id + "@HOST?type=tcp&security=reality&sni=a.example&fp=chrome&pbk=" + base64.RawURLEncoding.EncodeToString(append([]byte{9}, make([]byte, 31)...)) + "&sid=01",
		"vless ech":      "vless://" + id + "@HOST?type=tcp&security=tls&sni=a.example&ech=" + url.QueryEscape("a.example+https://HOST/dns-query"),
		"vless ws":       "vless://" + id + "@HOST?type=ws&security=tls&sni=a.example&path=/x",
		"vless grpc":     "vless://" + id + "@HOST?type=grpc&security=tls&sni=a.example&serviceName=x",
		"vless xhttp":    "vless://" + id + "@HOST?type=xhttp&security=tls&sni=a.example&path=/x",
		"vless kcp":      "vless://" + id + "@HOST?type=kcp&security=none",
		"trojan":         "trojan://p@HOST?sni=a.example",
		"shadowsocks":    "ss://YWVzLTI1Ni1nY206cHc@HOST",
		"hysteria2":      "hysteria2://p@HOST?sni=a.example",
		"hysteria2 hops": "hysteria2://p@HOST?sni=a.example&obfs=salamander&obfs-password=x",
		"hysteria":       "hysteria://HOST?auth=p&peer=a.example&upmbps=10&downmbps=10",
		"tuic":           "tuic://" + id + ":p@HOST?sni=a.example&heartbeat=1s",
		"anytls":         "anytls://p@HOST/?sni=a.example",
		"socks":          "socks://dTpw@HOST",
		"wireguard":      "wireguard://" + url.QueryEscape(key) + "@HOST?publickey=" + url.QueryEscape(public) + "&address=10.0.0.2/32&mtu=1280&keepalive=1",
	}
	var all sync.WaitGroup
	for name, raw := range links {
		all.Go(func() {
			port, heard := e26FreePort(t), &atomic.Int64{}
			host := "127.0.0.1:" + strconv.Itoa(port)
			tcp, err := net.Listen("tcp", host)
			if err != nil {
				t.Error(err)
				return
			}
			defer tcp.Close()
			udp, err := net.ListenPacket("udp", host)
			if err != nil {
				t.Error(err)
				return
			}
			defer udp.Close()
			go func() {
				for {
					c, err := tcp.Accept()
					if err != nil {
						return
					}
					heard.Add(1)
					c.Close()
				}
			}()
			go func() {
				b := make([]byte, 2000)
				for {
					if _, _, err := udp.ReadFrom(b); err != nil {
						if strings.Contains(err.Error(), "closed") {
							return
						}
						continue
					}
					heard.Add(1)
				}
			}()
			raw := strings.ReplaceAll(raw, url.QueryEscape("HOST"), "HOST")
			p, why := planConnection([]*ConfigEntry{entryOf(EntryData{Raw: strings.ReplaceAll(raw, "HOST", host) + "#x"})}, "t", ModeProxy)
			if why != "" {
				t.Errorf("%s: %s", name, why)
				return
			}
			var later []func()
			p.later = &later
			var ports proxyPorts
			inProxy, _, err := p.proxyLeg(t.Context(), &ports)
			if err != nil {
				t.Errorf("%s: %v", name, err)
				return
			}
			defer inProxy.stop()
			inTUN, err := p.legBehindTUN(t.Context(), tunSession())
			if err != nil {
				t.Errorf("%s, behind a tunnel: %v", name, err)
				return
			}
			defer inTUN.stop()
			time.Sleep(3 * time.Second)
			before := heard.Load()
			if before != 0 && !dialsUnasked([]*link.Node{p.nodes[0]}) {
				t.Errorf("%s: the server has heard from us %d times", name, before)
			}
			if name == "wireguard" {
				if before == 0 {
					t.Error("WireGuard speaks by itself, and nobody has heard it here")
				}
				return
			}
			for what, l := range map[string]*leg{"proxy": inProxy, "tunnel": inTUN} {
				had := heard.Load()
				ctx, done := context.WithTimeout(t.Context(), 1500*time.Millisecond)
				l.answers(ctx, "http://203.0.113.5/")
				done()
				if heard.Load() == had {
					t.Errorf("%s, %s: the server hears nothing when it is asked either", name, what)
				}
			}
		})
	}
	all.Wait()
}
