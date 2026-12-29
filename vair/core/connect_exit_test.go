package core

import (
	"context"
	"errors"
	"net"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"vair/internal/dpi"
	"vair/internal/enginecfg"
	"vair/internal/link"
)

const (
	exitHy2   = "hysteria2://p@198.51.100.7:443?sni=example.com#Exit"
	exitVless = "vless://00000000-0000-0000-0000-000000000001@198.51.100.8:443?type=ws&security=tls&sni=example.com#V"
)

func withPermanentExit(t *testing.T, raw string) {
	t.Helper()
	settingsMu.Lock()
	appSettings.PermanentExit = raw
	settingsMu.Unlock()
}

func TestWhichServersAConnectionGoesOver(t *testing.T) {
	a, b, x := fakeLink(fakeWorks, "A"), fakeLink(fakeSecond, "B"), exitHy2
	renamed := link.NodeBody(x) + "#another name"
	for _, c := range []struct {
		raws  []string
		exit  string
		way   []string
		added bool
		why   bool
	}{
		{[]string{a}, "", []string{a}, false, false},
		{[]string{a}, x, []string{a, x}, true, false},
		{[]string{a, b}, x, []string{a, b, x}, true, false},
		{[]string{a, renamed}, x, []string{a, renamed}, false, false},
		{[]string{renamed}, x, []string{renamed}, false, false},
		{[]string{x, a}, x, nil, false, true},
	} {
		way, added, why := wayOver(c.raws, c.exit)
		if !slices.Equal(way, c.way) || added != c.added || (why != "") != c.why {
			t.Errorf("%v with %q: %v, %v, %q", c.raws, c.exit, way, added, why)
		}
	}
}

// Whatever keeps the exit from being used is said, and never leaves it out.
func TestAPermanentExitIsNeverLeftOut(t *testing.T) {
	proxy := "socks5://192.0.2.30:1080#Proxy"
	http := "http://192.0.2.31:8080#H"
	withFakeEngines(t, fakeLink(fakeWorks, "A"), http, proxy, exitHy2)
	if why := SetPermanentExit(exitVless); why == "" || permanentExit() != "" {
		t.Error("a VLESS server has been taken for the exit")
	}
	if why := SetPermanentExit(exitHy2); why != "" || PermanentExit().Name != "Exit" || PermanentExit().Key == "" {
		t.Fatalf("%q, %+v", why, PermanentExit())
	}
	if _, now, err := ChangeSettings(map[string]any{"permanent_exit": "", "mux_enabled": true}); err != nil || now.PermanentExit != exitHy2 {
		t.Error("a window's settings have taken it away")
	}

	p := plan(t, ModeProxy, 0)
	if len(p.road) != 1 || p.exit == nil || p.exit.Name != "Exit" || p.name != "A → Exit" {
		t.Errorf("%+v", p)
	}
	st := p.state(ConnConnected)
	if st.Exit != "Exit" || st.ExitRaw != exitHy2 || st.ConnRaw != fakeLink(fakeWorks, "A") || len(st.ChainRaws) != 0 {
		t.Errorf("%+v", st)
	}
	if _, why := tryPlan(ModeProxy, 1); !strings.Contains(why, "does not carry UDP") {
		t.Errorf("over an HTTP proxy: %q", why)
	}
	if _, why := tryPlan(ModeProxy, 3, 0); !strings.Contains(why, "only be the last") {
		t.Errorf("the exit before another: %q", why)
	}
	if p := plan(t, ModeProxy, 3); p.exit != nil || p.fixed != "" || len(p.nodes) != 1 {
		t.Errorf("the exit by itself: %+v", p)
	}
	withPermanentExit(t, exitVless) // as if a row it follows had been edited
	if _, why := tryPlan(ModeProxy, 0); !strings.HasPrefix(why, "the permanent exit: only a") {
		t.Errorf("one that cannot be the exit: %q", why)
	}
	withPermanentExit(t, "nonsense")
	if _, why := tryPlan(ModeProxy, 0); !strings.HasPrefix(why, "the permanent exit: ") {
		t.Errorf("one that cannot be read: %q", why)
	}
}

func TestAutoPicksWhatLeadsToTheExit(t *testing.T) {
	a, b := fakeLink(fakeWorks, "A"), fakeLink(fakeSecond, "B")
	withFakeEngines(t, a, "http://192.0.2.31:8080#H", exitHy2, b)
	got := func() (out []string) {
		for _, c := range autoCandidates([]string{"connect-t"}, "", nil) {
			out = append(out, c.raw)
		}
		slices.Sort(out)
		return out
	}
	if n := len(got()); n != 4 {
		t.Fatalf("%d candidates without an exit", n)
	}
	withPermanentExit(t, exitHy2)
	if have := got(); !slices.Equal(have, []string{a, b}) {
		t.Errorf("candidates: %v", have)
	}
}

// A test goes to a server straight. The exit's own buttons do; the tests of many
// servers do not go to it.
func TestTestsOfManyLeaveTheExitOut(t *testing.T) {
	withFakeEngines(t, fakeLink(fakeWorks, "A"), exitHy2, fakeLink(fakeSecond, "B"))
	withPermanentExit(t, exitHy2)
	asked := make(chan string, 10)
	was := throughServer
	throughServer = func(_ context.Context, n *link.Node, _ time.Duration, _ func(context.Context, *http.Transport) error) error {
		asked <- n.Name
		return errors.New("no")
	}
	t.Cleanup(func() { throughServer = was })
	state.mu.Lock()
	state.activeTab = "connect-t"
	state.mu.Unlock()
	withNetwork(t, func() bool { return true })
	ran := func(start func()) string {
		start()
		if !waitTests(5*time.Second, func(*testRun) bool { return true }) {
			t.Fatal("the test goes on")
		}
		var names []string
		for len(asked) > 0 {
			names = append(names, <-asked)
		}
		slices.Sort(names)
		return strings.Join(names, " ")
	}
	pick := func(tabID string) []*ConfigEntry { return loadTestEntries(tabID, []int{0, 1, 2}) }
	for what, start := range map[string]func(){
		"a list":    func() { testList(testPing, pick) }, //nolint:errcheck
		"a refresh": func() { testServers(beginTest(testFresh, "connect-t"), false, false) },
		"the picker": func() {
			for _, raw := range dpi.OpenTab() {
				n, _ := link.ParseNode(raw)
				asked <- n.Name
			}
		},
	} {
		if got := ran(start); got != "A B" {
			t.Errorf("%s: asked %q", what, got)
		}
	}
	one := func(tabID string) []*ConfigEntry { return loadTestEntries(tabID, []int{1}) }
	if got := ran(func() { testList(testPing, one) }); got != "Exit" { //nolint:errcheck
		t.Errorf("the exit alone: asked %q", got)
	}
}

func TestTheExitFollowsItsRow(t *testing.T) {
	withFakeEngines(t, exitHy2)
	withPermanentExit(t, link.NodeBody(exitHy2)+"#as it was called")
	moved := strings.Replace(exitHy2, "198.51.100.7", "198.51.100.9", 1)
	followRaw(exitHy2, moved)
	if got := permanentExit(); got != moved {
		t.Errorf("the exit is %q", got)
	}
}

func TestAnotherExitIsAChangeToApply(t *testing.T) {
	withFakeEngines(t, fakeLink(fakeWorks, "A"))
	withPermanentExit(t, exitHy2)
	p := plan(t, ModeProxy, 0)
	r := p.recipe(proxySession("singbox"))
	for exit, want := range map[string]bool{
		exitHy2: false, link.NodeBody(exitHy2) + "#renamed": false, "": true,
		strings.Replace(exitHy2, "198.51.100.7", "198.51.100.9", 1): true,
	} {
		set := settingsNow()
		set.PermanentExit = exit
		if got := r.outdated(&set); got != want {
			t.Errorf("with %q: %v", exit, got)
		}
	}
}

// ── the port ─────────────────────────────────────────────────────────────────

// Any program of this computer can reach the port: it takes nothing without the
// login, and nothing that is not for the exit.
func TestTheRoadIsNobodysProxy(t *testing.T) {
	r, err := openRoad(newLeg("A"), []string{"198.51.100.7"})
	if err != nil {
		t.Fatal(err)
	}
	defer r.close()
	say := func(bytes ...[]byte) (string, net.Conn) {
		c, err := net.Dial("tcp", r.ln.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { c.Close() })
		c.SetDeadline(time.Now().Add(5 * time.Second)) //nolint:errcheck
		var got []byte
		buf := make([]byte, 64)
		for _, b := range bytes {
			c.Write(b) //nolint:errcheck
			n, err := c.Read(buf)
			got = append(got, buf[:n]...)
			if err != nil {
				return string(got) + "|closed", c
			}
		}
		return string(got), c
	}
	login := func(user, pass string) []byte {
		b := append([]byte{1, byte(len(user))}, user...)
		return append(append(b, byte(len(pass))), pass...)
	}
	mine := login(proxyAuthUser, proxyAuthPass)
	hello, associate := []byte{5, 1, 2}, []byte{5, 3, 0, 1, 0, 0, 0, 0, 0, 0}
	if got, _ := say([]byte{5, 1, 0}, associate); got != "\x05\xff|closed" {
		t.Errorf("without a login: %q", got)
	}
	if got, _ := say(hello, login("a", "b"), associate); got != "\x05\x02\x01\x01|closed" {
		t.Errorf("with a wrong one: %q", got)
	}
	if got, _ := say(hello, mine, []byte{5, 1, 0, 1, 1, 1, 1, 1, 0, 80}); !strings.HasPrefix(got, "\x05\x02\x01\x00\x05\x07") {
		t.Errorf("a TCP connection: %q", got)
	}
	got, c := say(hello, mine, associate)
	if !strings.HasPrefix(got, "\x05\x02\x01\x00\x05\x00\x00\x01\x7f\x00\x00\x01") {
		t.Fatalf("an association: %q", got)
	}
	port := int(got[len(got)-2])<<8 | int(got[len(got)-1])

	u, err := net.DialUDP("udp", nil, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: port})
	if err != nil {
		t.Fatal(err)
	}
	defer u.Close()
	r.mu.Lock()
	var flow *roadFlow
	for f := range r.flows {
		flow = f
	}
	r.mu.Unlock()
	kept := func() int {
		flow.mu.Lock()
		defer flow.mu.Unlock()
		return flow.unsaid
	}
	u.Write([]byte{0, 0, 0, 1, 1, 1, 1, 1, 0, 53, 'x'})       //nolint:errcheck
	u.Write([]byte{0, 0, 0, 1, 198, 51, 100, 7, 1, 187, 'x'}) //nolint:errcheck
	waitUntil(t, "the packet for the exit is taken", 5*time.Second, func() bool { return kept() > 0 })
	time.Sleep(50 * time.Millisecond)
	if kept() != 1 {
		t.Errorf("%d packets taken", kept())
	}
	other, _ := net.DialUDP("udp", nil, u.RemoteAddr().(*net.UDPAddr))
	defer other.Close()
	other.Write([]byte{0, 0, 0, 1, 198, 51, 100, 7, 1, 187, 'y'}) //nolint:errcheck
	time.Sleep(100 * time.Millisecond)
	if kept() != 1 {
		t.Error("a packet of another program has been taken")
	}
	c.Close()
	waitUntil(t, "the association is over", 5*time.Second, func() bool {
		r.mu.Lock()
		defer r.mu.Unlock()
		return len(r.flows) == 0
	})
}

// What has had no answer goes over another road again, and only so much of it.
func TestWhatHadNoAnswerIsSentAgain(t *testing.T) {
	f := &roadFlow{}
	for i := range roadUnsaid + 10 {
		f.keep([]byte{byte(i >> 8), byte(i)})
	}
	if f.unsaid != roadUnsaid/2+10 || len(f.packets) != roadUnsaid {
		t.Fatalf("%d of %d kept", f.unsaid, len(f.packets))
	}
	in, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer in.Close()
	in.SetReadBuffer(1 << 20) //nolint:errcheck
	conn, err := net.DialUDP("udp", nil, in.LocalAddr().(*net.UDPAddr))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	f.again(&roadWay{conn: conn})
	b := make([]byte, 8)
	for i := roadUnsaid / 2; i < roadUnsaid+10; i++ {
		in.SetReadDeadline(time.Now().Add(2 * time.Second)) //nolint:errcheck
		n, err := in.Read(b)
		if err != nil || n != 2 || int(b[0])<<8|int(b[1]) != i {
			t.Fatalf("packet %d: %v, %v", i, b[:n], err)
		}
	}
}

func TestWhatIsSentOverWhichRoad(t *testing.T) {
	now, next, was := newLeg("now"), newLeg("next"), newLeg("was")
	r := &road{now: now, tries: map[*leg]*roadTrial{}}
	is := func(when string, want map[*leg]bool) {
		t.Helper()
		got := r.ways()
		if len(got) != len(want) {
			t.Errorf("%s: %d roads", when, len(got))
		}
		for l, sends := range want {
			if s, there := got[l]; !there || s != sends {
				t.Errorf("%s: %s: %v", when, l.name, got)
			}
		}
	}
	is("one server", map[*leg]bool{now: true})
	r.try(next, false)
	is("one that is silent, and another", map[*leg]bool{now: true, next: true})
	r.withdraw(next)
	is("withdrawn", map[*leg]bool{now: true})
	trial := r.try(next, true)
	is("one that works, and another", map[*leg]bool{now: false, next: true})
	r.heard(now)
	select {
	case <-trial.heard:
		t.Error("an answer over the present one has been taken for the other's")
	default:
	}
	r.heard(next)
	<-trial.heard
	if r.take(next) != now || r.tried() {
		t.Error("not taken")
	}
	is("taken", map[*leg]bool{next: true, now: false})
	r.left = append(r.left, was)
	r.leave(now)
	is("left", map[*leg]bool{next: true, was: false})
}

// The engine of the exit has no way to it but the road.
func TestTheExitHasOnlyTheRoad(t *testing.T) {
	for name, raw := range map[string]string{
		"hysteria2": exitHy2,
		"on xray":   "hysteria2://p@198.51.100.7:443?sni=example.com&pinSHA256=" + strings.Repeat("ab", 32) + "#Exit",
		"wireguard": rawWG,
	} {
		n, err := link.ParseNode(raw)
		if err != nil {
			t.Fatal(name, err)
		}
		for _, mode := range []ConnMode{ModeProxy, ModeTUN} {
			s := proxySession(enginecfg.EngineForNode(n))
			cfg := s.ExitProxy(n, 1, 2, 3)
			if mode == ModeTUN {
				cfg = s.ExitBehindTUN(n, 1, 2, 3)
			}
			outs, _ := cfg["outbounds"].([]interface{})
			eps, _ := cfg["endpoints"].([]interface{})
			found := false
			for _, raw := range append(slices.Clone(outs), eps...) {
				out := raw.(map[string]interface{})
				if out["tag"] != "proxy" {
					continue
				}
				found = true
				way := out["detour"]
				if out["type"] == nil {
					stream, _ := out["streamSettings"].(map[string]interface{})
					sock, _ := stream["sockopt"].(map[string]interface{})
					way = sock["dialerProxy"]
				}
				if way == nil || way == "" {
					t.Errorf("%s, %s: it dials the server itself: %v", name, mode, out)
				}
			}
			if !found {
				t.Errorf("%s, %s: no server in %v", name, mode, cfg)
			}
		}
	}
}
