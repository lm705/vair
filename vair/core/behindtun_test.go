package core

import (
	"context"
	"net/http"
	"strings"
	"testing"
	"time"

	"vair/internal/enginecfg"
	"vair/internal/link"
)

func fakeSingboxLink(server, name string) string {
	return "hysteria2://secret@" + server + ":443?sni=a.example#" + name
}

// tunPlan is a plan for TUN, made without the rights to run one.
func tunPlan(t *testing.T, row int) *connPlan {
	p := plan(t, ModeProxy, row)
	p.mode = ModeTUN
	return p
}

// A connection moves between servers of different engines too, both ways, and
// what is open stays where it was.
func TestOpenConnectionsOutliveAChangeOfEngine(t *testing.T) {
	withFakeEngines(t, fakeLink(fakeWorks, "on xray"), fakeSingboxLink(fakeSecond, "on sing-box"), fakeLink(fakeThird, "on xray again"))
	if !connectNow(plan(t, ModeProxy, 0)) {
		t.Fatal(state.conn.snap().ErrMsg)
	}
	read, resp := stream(t)
	defer resp.Body.Close()
	if got := read(); got != fakeWorks {
		t.Fatalf("the stream begins on %q", got)
	}
	for i, server := range []string{fakeSecond, fakeThird} {
		row := i + 1
		if !connectNow(smooth(t, row)) {
			t.Fatalf("not moved to row %d: %+v", row, state.conn.snap())
		}
		if got := serverNow(t); got != server {
			t.Errorf("row %d: a new connection goes to %q", row, got)
		}
		if got := lines(read, 30); got != fakeWorks {
			t.Errorf("row %d: the open connection ended or moved: %q", row, got)
		}
	}
}

// Behind a tunnel a server has an engine of its own, whichever one carries it,
// and is asked through it, around the tunnel.
func TestEveryServerHasAnEngineOfItsOwnBehindATunnel(t *testing.T) {
	withFakeEngines(t, fakeLink(fakeWorks, "on xray"), fakeSingboxLink(fakeSecond, "on sing-box"))
	for row, want := range []struct{ engine, named, server string }{
		{"xray", "xray + sing-box", fakeWorks}, {"singbox", "sing-box", fakeSecond},
	} {
		p := tunPlan(t, row)
		if p.engine != want.engine || p.enginesInTUN() != want.named {
			t.Errorf("row %d: %s, %s", row, p.engine, p.enginesInTUN())
		}
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		l, err := p.legBehindTUN(ctx, tunSession())
		cancel()
		if err != nil {
			t.Fatal(err)
		}
		tr := l.ask()
		resp, err := (&http.Client{Transport: tr, Timeout: 3 * time.Second}).Get("http://probe.invalid/who")
		if err != nil {
			t.Fatal(err)
		}
		b := make([]byte, 32)
		n, _ := resp.Body.Read(b)
		resp.Body.Close()
		tr.CloseIdleConnections()
		if string(b[:n]) != want.server || l.servers[0] != want.server {
			t.Errorf("row %d: %q answers, the leg is to %v", row, b[:n], l.servers)
		}
		l.stop()
	}
}

// Which servers an open tunnel can be led to without being made anew.
func TestATunnelIsLedToAServerOfEitherEngine(t *testing.T) {
	withFakeEngines(t, fakeLink(fakeWorks, "first"), fakeLink(fakeSecond, "on xray"), fakeSingboxLink(fakeThird, "on sing-box"))
	at := tunPlan(t, 0)
	up := at.state(ConnConnected)
	session := tunSession()
	l := at.newLeg(1, 2)
	legs := newLegSwitch(l)
	parts := sessionParts{legs: legs}
	for row := 1; row <= 2; row++ {
		p := tunPlan(t, row)
		p.keepOpen = true
		if why := p.unfit(up, parts); why == "" {
			t.Errorf("row %d: led there by a tunnel bound to its server", row)
		}
	}
	legs.tunnel = newTunnelShape(session, "vair-test", 1081, at.nodes)
	if legs.tunnel == nil {
		t.Fatal("no files")
	}
	defer legs.tunnel.dropFiles()
	legs.tunnel.builtAs(hybridTUNConfig(session, at.nodes, "vair-test", 1081))
	for row := 1; row <= 2; row++ {
		p := tunPlan(t, row)
		p.keepOpen = true
		if why := p.unfit(up, parts); why != "" {
			t.Errorf("row %d: %s", row, why)
		}
		if _, ok := legs.tunnel.fits(p.nodes); !ok {
			t.Errorf("row %d takes another tunnel", row)
		}
	}
}

// The connections panel and the rule counters read the engine that chooses the
// routes. The one behind a tunnel tells of the same connections again.
func TestTheServersEngineCountsNoConnections(t *testing.T) {
	withEngineLogSettings(t, true, false)
	recordConnections(t)
	line := "+0700 2026-08-15 19:38:01 INFO [%s 0ms] inbound/socks[socks-in]: inbound connection to example.com:443\n"
	for id, routes := range map[string]bool{"1503289801": false, "1503289802": true} {
		conns.Lock()
		conns.m = map[int64]*connEntry{}
		conns.Unlock()
		tunConns.Lock()
		tunConns.m = map[string]*connEntry{}
		tunConns.Unlock()
		pumpProcLog("singbox", strings.NewReader(strings.ReplaceAll(line, "%s", id)), routes, nil)
		if got := len(LiveConnections()) == 1; got != routes {
			t.Errorf("chooses the routes = %v: in the panel = %v", routes, got)
		}
	}
	ClearConnectionTotals()
}

// The real sing-box takes what is built for it, for every kind of server it has
// and every way of asking for names.
func TestTheEngineBehindATunnelIsAccepted(t *testing.T) {
	_, singbox := e26Engines(t)
	if singbox == "" {
		t.Skip("sing-box not in bin/ (scripts/download-engines.*) and VAIR_TEST_SINGBOX unset")
	}
	jsonLink := func(outbound string) string {
		links, _ := link.JSONConfigsInText(outbound)
		if len(links) != 1 {
			t.Fatalf("not read: %s", outbound)
		}
		return links[0]
	}
	xray := mustNode(t, rawVless)
	kinds := map[string]string{
		"Hysteria2":    "hysteria2://pw@192.0.2.31:443?sni=a.example",
		"port hopping": "hysteria2://pw@192.0.2.31:443?sni=a.example&mport=20000-30000&obfs=salamander&obfs-password=x",
		"TUIC":         "tuic://" + e26UUID + ":pw@192.0.2.32:443?sni=a.example&alpn=h3",
		"WireGuard":    "wireguard://" + wgPriv + "@192.0.2.33:51820?publickey=" + wgPub + "&address=10.0.0.2/32",
		"AnyTLS":       "anytls://pw@192.0.2.34:443/?sni=a.example",
		"Hysteria":     "hysteria://192.0.2.35:443?auth=a&peer=a.example&upmbps=30&downmbps=200",
		"SSH":          jsonLink(`{"type":"ssh","server":"192.0.2.36","server_port":22,"user":"u","password":"p"}`),
		"SOCKS4":       jsonLink(`{"type":"socks","version":"4","server":"192.0.2.37","server_port":1080}`),
	}
	for _, remote := range []string{"https://192.0.2.53/dns-query", "https://dns.example/dns-query", "h3://192.0.2.53/dns-query", ""} {
		for kind, raw := range kinds {
			n := mustNode(t, raw)
			if remote != "" && !enginecfg.ResolvesSites(n) {
				continue // it asks nobody
			}
			s := tunSession()
			s.RemoteDNS = remote
			cfg := s.BehindTUN(enginecfg.EngineForNode(n), []*link.Node{n}, 18888, 18889)
			if cfg == nil {
				t.Errorf("%s: no configuration", kind)
				continue
			}
			if msg := e26Check(t, "singbox", singbox, cfg); msg != "" {
				t.Errorf("%s, %q: sing-box refuses it: %s", kind, remote, msg)
			}
			for _, chain := range [][]*link.Node{{n, xray}, {xray, n}} {
				halves, why := enginecfg.SplitChain(chain)
				if why != "" {
					t.Errorf("%s in a chain: %s", kind, why)
					continue
				}
				up, down := s.ChainBehindTUN(halves[0], halves[1], 18888, 18889, 18890)
				half := up
				if halves[1].Engine == "singbox" {
					half = down
				}
				if msg := e26Check(t, "singbox", singbox, half); msg != "" {
					t.Errorf("%s in a chain, %s first, %q: sing-box refuses it: %s", kind, halves[0].Engine, remote, msg)
				}
			}
		}
	}
}
