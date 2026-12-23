package core

import (
	"context"
	"fmt"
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
	oldProbe, oldSettle := probeSite, dpiPickSettle
	probeSite = func(_ context.Context, url string) DPIPickProbe {
		if open(url) {
			return DPIPickProbe{OK: true, Ms: 10}
		}
		return DPIPickProbe{Err: "reset"}
	}
	dpiPickSettle = 0
	t.Cleanup(func() { probeSite, dpiPickSettle = oldProbe, oldSettle })
}

func (f *fakeDPIHelper) lastStart() *api.Request {
	f.mu.Lock()
	defer f.mu.Unlock()
	if !f.running || len(f.starts) == 0 {
		return nil
	}
	return f.starts[len(f.starts)-1]
}

func checkOver(t *testing.T) DPIPickState {
	t.Helper()
	eventually(t, "the check is over", func() bool { return !dpiPicking.Load() })
	return DPIPickStatus()
}

// A check of the sites' strategies: the pass without the bypass leaves the VPN
// servers' half running, the routes stay what they were throughout, nothing
// else touches the engine meanwhile, and the bypass is back as it was after.
func TestACheckOfStrategiesLeavesTheConnectionAlone(t *testing.T) {
	f := withDPIHelper(t)
	withProxySettings(t, func(s *AppSettings) {
		s.DPIPreset, s.DPIServices = "general", []string{"youtube"}
		s.DPIVPN, s.DPIVPNStrategy = true, "tls-1"
		s.DPIPickSets, s.DPIPickSites = []string{}, []string{"example.org"}
	})
	noteVPNTargets(api.DPIVPNTarget{IP: "203.0.113.7", Port: 443})
	if err := SetDPIEnabled(true); err != nil {
		t.Fatal(err)
	}
	before := dpiRoutedSig()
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
		if got := dpiRoutedSig(); got != before {
			bad("the routes changed during the check: %q", got)
		}
		if UseDPIPreset("second") == nil || SetDPIEnabled(false) == nil {
			bad("the engine was taken from the check")
		}
		if err := StartDPIVPNPick("tls", PickAll); err == nil {
			bad("two checks at once")
		}
		if _, err := UpdateDPIBundle(); err == nil {
			bad("the sets were updated under the check")
		}
		return len(r.Domains) > 0 && r.Preset == "second"
	})
	if err := StartDPIPick(PickAll); err != nil {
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
	if r := f.lastStart(); r == nil || r.Preset != "general" || len(r.Services) != 1 || dpiRoutedSig() != before {
		t.Errorf("after the check the engine runs %+v", r)
	}
	settingsMu.RLock()
	preset := appSettings.DPIPreset
	settingsMu.RUnlock()
	if preset != "general" {
		t.Errorf("a refused choice was stored: %q", preset)
	}
}

// A TUN session that comes up in the middle of a check ends it: what is opened
// after that goes into the tunnel, and would pass for the strategy's doing.
func TestACheckOfStrategiesEndsWhenATunnelComesUp(t *testing.T) {
	f := withDPIHelper(t)
	withProxySettings(t, func(s *AppSettings) { s.DPIPickSets, s.DPIPickSites = []string{}, []string{"example.org"} })
	cm := state.conn
	cm.mu.Lock()
	saved := cm.state
	cm.mu.Unlock()
	t.Cleanup(func() { cm.mu.Lock(); cm.state = saved; cm.mu.Unlock() })
	sitesOpen(t, func(string) bool {
		if r := f.lastStart(); r != nil && r.Preset == "second" {
			cm.mu.Lock()
			cm.state = ConnState{Status: ConnConnecting, Mode: ModeTUN}
			cm.mu.Unlock()
			return true
		}
		return false
	})
	if err := StartDPIPick(PickAll); err != nil {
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
	f := withDPIHelper(t)
	withProxySettings(t, func(s *AppSettings) {
		s.DPIPreset, s.DPIServices = "general", []string{"youtube"}
		s.DPIPickSets, s.DPIPickSites = []string{}, []string{"example.org"}
	})
	if err := SetDPIEnabled(true); err != nil {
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
	if err := StartDPIPick(PickAll); err != nil {
		t.Fatal(err)
	}
	checkOver(t)
	note, on := dpiNoteNow()
	if on || f.lastStart() != nil || !strings.Contains(note, "no such list") {
		t.Errorf("on %v, engine on %+v, note %q", on, f.lastStart(), note)
	}
}

// While the VPN servers' strategies are being checked no test is made: it would
// measure whatever strategy is being tried.
func TestNoTestsDuringACheckOfTheVPNStrategies(t *testing.T) {
	if err := beginStrategyCheck(&dpiVPNPicking); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { dpiVPNPicking.Store(false) })
	for name, start := range map[string]func() error{
		"PING ALL":  func() error { return PingAll("", "", nil) },
		"SPEED ALL": func() error { return SpeedAll("", "", nil) },
		"IP ALL":    func() error { return ExitAll("", "", nil) },
		"ping":      func() error { return PingOne(0, "x") },
	} {
		if start() == nil {
			t.Errorf("%s started during the check", name)
		}
	}
	if beginStrategyCheck(&dpiPicking) == nil {
		dpiPicking.Store(false)
		t.Error("two checks at once")
	}
}

// Of the UDP servers a check takes no more than the engine can hold beside the
// connection's own.
func TestACheckTakesNoMoreUDPServersThanTheEngineHolds(t *testing.T) {
	const tab = "check-udp"
	var list []*ConfigEntry
	for i := 0; i < 40; i++ {
		list = append(list, &ConfigEntry{Index: i, Raw: fmt.Sprintf("hysteria2://pw@203.0.113.%d:443?sni=example.com#%d", i+1, i)})
	}
	state.mu.Lock()
	oldTab := state.activeTab
	state.tabEntries[tab], state.activeTab = list, tab
	state.mu.Unlock()
	t.Cleanup(func() {
		state.mu.Lock()
		delete(state.tabEntries, tab)
		state.activeTab = oldTab
		state.mu.Unlock()
	})
	withEmptyVPNTargets(t)
	servers := vpnPickServers(api.VPNProtoQUIC)
	if len(servers) != maxVPNPickUDPServers {
		t.Fatalf("%d servers", len(servers))
	}
	ensureVPNConnTarget(mustNode(t, "wireguard://AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=@198.51.100.1:51820?publickey=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=&address=10.0.0.2/32#own"))
	collectVPNTargets(servers, time.Second)
	if got := vpnTargetList(vpnKinds{QUIC: "s", WireGuard: "s"}); len(got) != maxVPNPickUDPServers+1 {
		t.Errorf("the engine gets %d of %d servers", len(got), maxVPNPickUDPServers+1)
	}
}
