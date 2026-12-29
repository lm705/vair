package core

import (
	"encoding/binary"
	"fmt"
	"maps"
	"net"
	"strconv"
	"testing"
	"time"

	"vair/internal/link"
)

// socksUDP is a program's UDP socket behind a SOCKS port.
type socksUDP struct {
	t     *testing.T
	udp   *net.UDPConn
	close func()
}

func openSOCKSUDP(t *testing.T, port int) *socksUDP {
	t.Helper()
	c, err := net.Dial("tcp", "127.0.0.1:"+strconv.Itoa(port))
	if err != nil {
		t.Fatal(err)
	}
	c.SetDeadline(time.Now().Add(5 * time.Second)) //nolint:errcheck
	b := make([]byte, 64)
	c.Write([]byte{5, 1, 0}) //nolint:errcheck
	c.Read(b)                //nolint:errcheck
	c.Write([]byte{5, 3, 0, 1, 0, 0, 0, 0, 0, 0})
	if n, err := c.Read(b); err != nil || n < 10 || b[1] != 0 {
		t.Fatalf("UDP ASSOCIATE: % x %v", b[:n], err)
	}
	c.SetDeadline(time.Time{}) //nolint:errcheck
	u, err := net.DialUDP("udp4", nil, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: int(binary.BigEndian.Uint16(b[8:]))})
	if err != nil {
		t.Fatal(err)
	}
	return &socksUDP{t: t, udp: u, close: func() { u.Close(); c.Close() }}
}

// ask sends a datagram and returns who answered and what: "" is nobody.
func (s *socksUDP) ask(ip string, port int, text string) (from, answer string) {
	d := append([]byte{0, 0, 0, 1}, net.ParseIP(ip).To4()...)
	s.udp.Write(append(binary.BigEndian.AppendUint16(d, uint16(port)), text...)) //nolint:errcheck
	s.udp.SetReadDeadline(time.Now().Add(3 * time.Second))                       //nolint:errcheck
	b := make([]byte, 2000)
	n, err := s.udp.Read(b)
	if err != nil || n < 10 {
		return "", ""
	}
	return net.IP(b[4:8]).String(), string(b[10:n])
}

// One socket of a program writes to an address that goes out directly, then to
// one that goes through the VPN, then to another direct one, with real engines:
// each datagram takes the way of its own address. The second used to follow the
// first, past the VPN; and with the engine's own remedy, a connected socket, it
// was handed to the first address. The direct ones leave from one port, as they
// do without the relay, which is what games and calls between computers need.
func TestEveryAddressOfAUDPSocketTakesItsOwnRouteLive(t *testing.T) {
	xray, singbox := e26Engines(t)
	if xray == "" || singbox == "" {
		t.Skip("xray / sing-box not in bin/ (scripts/download-engines.*) and VAIR_TEST_XRAY / VAIR_TEST_SINGBOX unset")
	}
	useDatabasesBeside(t, xray)
	e26UseEngines(t, xray, singbox)

	type m = map[string]interface{}
	type l = []interface{}
	const here, there, other, exit = "127.0.0.2", "127.0.0.3", "127.0.0.4", "127.0.0.9"
	port := e26FreePort(t)
	for _, ip := range []string{here, there, other} {
		e, err := net.ListenPacket("udp4", net.JoinHostPort(ip, strconv.Itoa(port)))
		if err != nil {
			t.Skipf("no %s on this system: %v", ip, err)
		}
		defer e.Close()
		go func() { // says who asked, and what
			b := make([]byte, 2000)
			for {
				n, from, err := e.ReadFrom(b)
				if err != nil {
					return
				}
				fmt.Fprintf(writerTo{e, from}, "%s %s", from, b[:n])
			}
		}()
	}
	server := e26FreePort(t)
	e26Server(t, singbox, []string{"run", "--disable-color", "-c"}, m{
		"log":       m{"level": "warn"},
		"inbounds":  l{m{"type": "shadowsocks", "listen": "127.0.0.1", "listen_port": server, "method": "aes-256-gcm", "password": "pw"}},
		"outbounds": l{m{"type": "direct", "inet4_bind_address": exit}},
	}, server)
	node := mustNode(t, "ss://YWVzLTI1Ni1nY206cHc@127.0.0.1:"+strconv.Itoa(server))

	for _, engine := range []string{"xray", "singbox"} {
		t.Run(engine, func(t *testing.T) {
			withProxySettings(t, func(s *AppSettings) {
				s.SocksAuth, s.HttpAuth, s.BlockLAN = false, false, false
				s.RoutingMode, s.RuleOrder = "proxy_all", []string{"proxy", "direct", "block"}
				s.ProxyDomains, s.ProxyDomainsDisabled = []string{there}, false
			})
			session := proxySession(engine)
			relay, err := openDirectUDP(session)
			if err != nil {
				t.Fatal(err)
			}
			defer relay.Close()
			httpPort, socksPort := e26FreePort(t), e26FreePort(t)
			cfg := session.Xray([]*link.Node{node}, httpPort, socksPort)
			if engine == "singbox" {
				cfg = session.SingboxProxy([]*link.Node{node}, httpPort, socksPort)
			}
			run, err := startEngine(engine, cfg, "direct-udp-test")
			if err != nil {
				t.Fatal(err)
			}
			defer run.stop()
			if err := run.listening(t.Context(), 8*time.Second, httpPort, socksPort); err != nil {
				t.Fatal(err)
			}

			s := openSOCKSUDP(t, socksPort)
			defer s.close()
			ports := map[string]bool{}
			for i, ip := range []string{here, there, other, here, there, other, other} {
				text := fmt.Sprintf("%d to %s", i, ip)
				from, answer := s.ask(ip, port, text)
				var asker, got string
				if n, _ := fmt.Sscanf(answer, "%s", &asker); n == 1 {
					got = answer[len(asker)+1:]
				}
				host, p, _ := net.SplitHostPort(asker)
				want := "127.0.0.1"
				if ip == there {
					want = exit
				} else {
					ports[p] = true
				}
				if from != ip || got != text || host != want {
					t.Errorf("%s: %q answered %q, asked from %q; want it asked from %s", text, from, got, asker, want)
				}
			}
			if len(ports) != 1 {
				t.Errorf("the direct addresses were written to from %d ports: %v", len(ports), ports)
			}

			// Begun behind the VPN, a socket stays there, as before.
			v := openSOCKSUDP(t, socksPort)
			defer v.close()
			for _, ip := range []string{there, here} {
				if _, answer := v.ask(ip, port, "x"); len(answer) < len(exit) || answer[:len(exit)] != exit {
					t.Errorf("begun at %s, %s was asked from %q", there, ip, answer)
				}
			}
		})
	}
}

type writerTo struct {
	net.PacketConn
	to net.Addr
}

func (w writerTo) Write(b []byte) (int, error) { return w.WriteTo(b, w.to) }

// What the relay takes from the engine's log is kept from the user, who has not asked
// for lines of this level; with verbose logs on they are there.
func TestLinesForTheRelayAreNotForTheUser(t *testing.T) {
	info := []byte("+0700 2026-08-16 14:02:32 \x1b[36mINFO\x1b[0m [\x1b[38;5;87m414\x1b[0m 0ms] inbound/tun[tun-in]: inbound packet connection from 172.19.0.1:5000")
	warn := []byte("+0700 2026-08-16 14:02:32 \x1b[33mWARN\x1b[0m something INFO")
	for _, c := range []struct {
		set        func(*AppSettings)
		info, told bool
	}{
		{func(s *AppSettings) {}, false, true},
		{func(s *AppSettings) { s.VerboseLogs = true }, true, true},
		{func(s *AppSettings) { s.RuleStats = true }, true, true},
	} {
		withProxySettings(t, func(s *AppSettings) { s.VerboseLogs, s.RuleStats = false, false; c.set(s) })
		if got := lineForUser("singbox", info); got != c.info {
			t.Errorf("verbose %v, counters %v: a line at info is for the user: %v", appSettings.VerboseLogs, appSettings.RuleStats, got)
		}
		if !lineForUser("singbox", warn) || !lineForUser("xray", info) {
			t.Error("a line the settings ask for is kept from the user")
		}
	}
}

// The relay understands every login the tunnel's configuration has for it.
func TestTheRelayKnowsTheLoginsOfTheRules(t *testing.T) {
	withProxySettings(t, func(s *AppSettings) {
		s.DirectApps, s.DirectAppsDisabled = []string{"free.exe"}, false
		s.RulesJSONEnabled = true
		s.RulesJSON = `[{"outboundTag":"proxy","process":["game.exe"]},{"outboundTag":"direct","ip":["198.51.100.0/24"]}]`
	})
	session := tunSession()
	relay, err := openDirectUDP(session)
	if err != nil {
		t.Fatal(err)
	}
	defer relay.Close()
	cfg := hybridTUNConfig(session, []*link.Node{mustNode(t, "ss://YWVzLTI1Ni1nY206cHc@192.0.2.1:8388")}, "vair-1", 10001)
	kinds, seen := udpKinds(session.OwnerUser, session.DirectUDP), map[string]string{}
	for _, raw := range cfg["outbounds"].([]interface{}) {
		out := raw.(map[string]interface{})
		if out["server_port"] != relay.Port() || out["username"] == session.Hop.User {
			continue
		}
		k, known := kinds(out["username"].(string))
		if !known || k.Tag != out["tag"] || k.Program == nil {
			t.Errorf("the login %v is read as %+v, %v", out["username"], k, known)
			continue
		}
		who := ""
		for _, p := range []string{"free", "game", "other"} {
			if k.Program(`C:\Programs\` + p + `.EXE`) {
				who += p + " "
			}
		}
		seen[who] = fmt.Sprintf("all %v, held %v", k.All, k.Held)
	}
	want := map[string]string{"free ": "all true, held true", "game ": "all false, held true", "other ": "all false, held false"}
	if !maps.Equal(seen, want) {
		t.Errorf("the logins are %v, want %v", seen, want)
	}
	if _, known := kinds("someone"); known {
		t.Error("anybody's login is known")
	}
}
