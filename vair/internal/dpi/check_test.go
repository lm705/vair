package dpi

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"vair/helper/api"
)

// sitesOpen stands in for the network during a check of the sites' strategies:
// open says whether a site opens with the engine as f has it now.
func sitesOpen(t *testing.T, open func(url string) bool) {
	t.Helper()
	oldProbe, oldSettle := probeSite, pickSettle
	probeSite = func(_ context.Context, url string) PickProbe {
		if open(url) {
			return PickProbe{OK: true, Ms: 10}
		}
		return PickProbe{Err: "reset"}
	}
	pickSettle = 0
	t.Cleanup(func() { probeSite, pickSettle = oldProbe, oldSettle })
}

func (f *fakeHelper) lastStart() *api.Request {
	f.mu.Lock()
	defer f.mu.Unlock()
	if !f.running || len(f.starts) == 0 {
		return nil
	}
	return f.starts[len(f.starts)-1]
}

func checkOver(t *testing.T) PickState {
	t.Helper()
	eventually(t, "the check is over", func() bool { return !sitePicking.Load() })
	return PickStatus()
}

// A check of the sites' strategies: the pass without the bypass leaves the VPN
// servers' half running, the routes stay what they were throughout, nothing
// else touches the engine meanwhile, and the bypass is back as it was after.
func TestACheckOfStrategiesLeavesTheConnectionAlone(t *testing.T) {
	f := withHelper(t)
	withSettings(t, func(s *Settings) {
		s.Preset, s.Services = "general", []string{"youtube"}
		s.VPN, s.VPNStrategy = true, "tls-1"
		s.PickSets, s.PickSites = []string{}, []string{"example.org"}
	})
	noteVPNTargets(api.DPIVPNTarget{IP: "203.0.113.7", Port: 443})
	if err := SetEnabled(true); err != nil {
		t.Fatal(err)
	}
	before := RoutedSig()
	if before == "" {
		t.Fatal("nothing routed")
	}

	var mu sync.Mutex
	var passes, wrong []string
	bad := func(format string, args ...any) {
		wrong = append(wrong, fmt.Sprintf(format, args...))
	}
	sitesOpen(t, func(url string) bool {
		mu.Lock()
		defer mu.Unlock()
		r := f.lastStart()
		if r == nil {
			bad("the engine is down, and the VPN servers' bypass with it")
			return false
		}
		passes = append(passes, r.Preset+"/"+strings.Join(r.Domains, ","))
		if r.VPN == nil || r.VPN.Strategy != "tls-1" {
			bad("a pass without the VPN servers' bypass: %+v", r.VPN)
		}
		if got := RoutedSig(); got != before {
			bad("the routes changed during the check: %q", got)
		}
		if UsePreset("second") == nil || SetEnabled(false) == nil {
			bad("the engine was taken from the check")
		}
		if err := StartVPNPick("tls", PickAll); err == nil {
			bad("two checks at once")
		}
		if _, err := UpdateBundle(); err == nil {
			bad("the sets were updated under the check")
		}
		return len(r.Domains) > 0 && r.Preset == "second"
	})
	if err := StartPick(PickAll); err != nil {
		t.Fatal(err)
	}
	st := checkOver(t)
	mu.Lock()
	defer mu.Unlock()
	for _, w := range wrong {
		t.Error(w)
	}
	if want := "general/ general/example.org second/example.org"; strings.Join(passes, " ") != want {
		t.Errorf("passes %q, want %q", passes, want)
	}
	if st.Best != "second" || st.Blocked != 1 || st.Error != "" {
		t.Errorf("result: %+v", st)
	}
	if r := f.lastStart(); r == nil || r.Preset != "general" || len(r.Services) != 1 || RoutedSig() != before {
		t.Errorf("after the check the engine runs %+v", r)
	}
	if preset := Load().Preset; preset != "general" {
		t.Errorf("a refused choice was stored: %q", preset)
	}
}

// A TUN session that comes up in the middle of a check ends it: what is opened
// after that goes into the tunnel, and would pass for the strategy's doing.
func TestACheckOfStrategiesEndsWhenATunnelComesUp(t *testing.T) {
	f := withHelper(t)
	withSettings(t, func(s *Settings) { s.PickSets, s.PickSites = []string{}, []string{"example.org"} })
	withSession(t, SessionState{})
	sitesOpen(t, func(string) bool {
		if r := f.lastStart(); r != nil && r.Preset == "second" {
			setSession(SessionState{Coming: true, TUN: true})
			return true
		}
		return false
	})
	if err := StartPick(PickAll); err != nil {
		t.Fatal(err)
	}
	st := checkOver(t)
	if st.Error == "" || st.Cancelled || len(st.Rows) != 1 || st.Best != "" {
		t.Errorf("the pass through the tunnel was counted: %+v", st)
	}
	if f.lastStart() != nil {
		t.Error("the bypass was off before the check and runs after it")
	}
}

// A bypass that does not come back after a check is off, and says why — it is
// not left on the strategy that was tried last.
func TestABypassThatDoesNotComeBackAfterACheckSaysSo(t *testing.T) {
	f := withHelper(t)
	withSettings(t, func(s *Settings) {
		s.Preset, s.Services = "general", []string{"youtube"}
		s.PickSets, s.PickSites = []string{}, []string{"example.org"}
	})
	if err := SetEnabled(true); err != nil {
		t.Fatal(err)
	}
	sitesOpen(t, func(string) bool { return false })
	f.set(func() {
		f.refuse = func(r *api.Request) string {
			if r.Op == api.OpDPIStart && len(r.Services) > 0 { // the bypass's own selection
				return "no such list"
			}
			return ""
		}
	})
	if err := StartPick(PickAll); err != nil {
		t.Fatal(err)
	}
	checkOver(t)
	note, on := noteNow()
	if on || f.lastStart() != nil || !strings.Contains(note, "no such list") {
		t.Errorf("on %v, engine on %+v, note %q", on, f.lastStart(), note)
	}
}

// While the VPN servers' strategies are being checked no test of a server may
// start, and no other check.
func TestACheckOfTheVPNStrategiesIsAlone(t *testing.T) {
	if VPNCheckRunning() != nil {
		t.Fatal("a check runs already")
	}
	if err := beginStrategyCheck(&vpnPicking); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { vpnPicking.Store(false) })
	if VPNCheckRunning() == nil {
		t.Error("tests may start during the check")
	}
	if beginStrategyCheck(&sitePicking) == nil {
		sitePicking.Store(false)
		t.Error("two checks at once")
	}
}

// Of the UDP servers a check takes no more than the engine can hold beside the
// connection's own.
func TestACheckTakesNoMoreUDPServersThanTheEngineHolds(t *testing.T) {
	program.Lock()
	for i := 0; i < 40; i++ {
		program.tab = append(program.tab, fmt.Sprintf("hysteria2://pw@203.0.113.%d:443?sni=example.com#%d", i+1, i))
	}
	program.Unlock()
	t.Cleanup(func() { program.Lock(); program.tab = nil; program.Unlock() })
	withEmptyVPNTargets(t)
	servers := vpnPickServers(api.VPNProtoQUIC)
	if len(servers) != maxVPNPickUDPServers {
		t.Fatalf("%d servers", len(servers))
	}
	EnsureConnServer(mustNode(t, "wireguard://AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=@198.51.100.1:51820?publickey=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=&address=10.0.0.2/32#own"))
	collectVPNTargets(servers, time.Second)
	if got := vpnTargetList(vpnKinds{QUIC: "s", WireGuard: "s"}); len(got) != maxVPNPickUDPServers+1 {
		t.Errorf("the engine gets %d of %d servers", len(got), maxVPNPickUDPServers+1)
	}
}

// Beside a VPN connection the names of what is checked go to the resolver of the
// bypass's sites, once each, and never to the system's.
func TestACheckBesideAVPNKeepsItsNamesFromTheProvider(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	defer srv.Close()
	_, port, _ := net.SplitHostPort(srv.Listener.Addr().String())
	var mu sync.Mutex
	var asked []string
	fail := false
	old := lookupAround
	lookupAround = func(_ context.Context, host string) ([]net.IP, error) {
		mu.Lock()
		defer mu.Unlock()
		asked = append(asked, host)
		if fail {
			return nil, errors.New("no answer")
		}
		return []net.IP{net.ParseIP("127.0.0.1")}, nil
	}
	t.Cleanup(func() {
		lookupAround = old
		pickSites.Lock()
		pickSites.addrs = nil
		pickSites.Unlock()
	})
	pickSites.Lock()
	pickSites.addrs = map[string]string{}
	pickSites.Unlock()

	// localhost is in the hosts file: the system answers it without a request.
	if p := probeSite(context.Background(), "http://localhost:"+port+"/"); !p.OK || len(asked) > 0 {
		t.Errorf("no connection: %+v, asked %v", p, asked)
	}
	for _, s := range []SessionState{{Up: true}, {Coming: true}} {
		withSession(t, s)
		for range 2 {
			if p := probeSite(context.Background(), "http://site.invalid:"+port+"/"); !p.OK {
				t.Errorf("%+v: %+v", s, p)
			}
		}
	}
	if strings.Join(asked, " ") != "site.invalid" {
		t.Errorf("asked %v, want the site once", asked)
	}
	fail = true
	if p := probeSite(context.Background(), "https://other.invalid/"); p.Err != "dns" {
		t.Errorf("a name with no answer: %+v", p)
	}
	url := discordRTCURL
	discordRTCURL = "https://voice.invalid/rtc"
	t.Cleanup(func() { discordRTCURL = url })
	if fetchDiscordRTC(context.Background()) != nil || asked[len(asked)-1] != "voice.invalid" {
		t.Errorf("the list of voice servers: asked %v", asked)
	}
}
