package core

import (
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"vair/internal/link"
)

func testRecipe(t *testing.T, mode ConnMode, engine string) *recipe {
	t.Helper()
	p := &connPlan{mode: mode, engine: engine, nodes: []*link.Node{configNode(engine)}}
	if mode == ModeTUN {
		return p.recipe(tunSession())
	}
	return p.recipe(proxySession(engine))
}

// "Reconnect to apply" is for a change that a reconnect applies: in this mode,
// with this server.
func TestAChangeOfSettingsLeavesASessionBehind(t *testing.T) {
	withProxySettings(t, func(s *AppSettings) {
		*s = defaultSettings()
		s.DirectDomains, s.BlockDomains = []string{"a.example", "b.example"}, []string{"ads.example"}
		s.ProxyDomainsDisabled = true
	})
	const both, tun, proxy, none = "tun proxy", "tun", "proxy", ""
	for _, c := range []struct {
		name string
		edit func(*AppSettings)
		in   string // where it matters: a mode, or a mode with one of the engines
	}{
		{"a program without VPN", func(s *AppSettings) { s.DirectApps = []string{"game.exe"} }, tun},
		{"the same, the list switched off", func(s *AppSettings) { s.DirectApps, s.DirectAppsDisabled = []string{"game.exe"}, true }, none},
		{"a site without VPN", func(s *AppSettings) { s.DirectDomains = []string{"a.example", "b.example", "c.example"} }, both},
		{"a site swapped for another", func(s *AppSettings) { s.DirectDomains = []string{"a.example", "c.example"} }, both},
		{"the list in another order", func(s *AppSettings) { s.DirectDomains = []string{"b.example", "a.example"} }, none},
		{"a blank line", func(s *AppSettings) { s.DirectDomains = []string{"a.example", " ", "b.example"} }, none},
		{"the list switched off", func(s *AppSettings) { s.DirectDomainsDisabled = true }, both},
		{"a list switched on with nothing in it", func(s *AppSettings) { s.ProxyDomainsDisabled = false }, none},
		{"a site in a list switched off", func(s *AppSettings) { s.ProxyDomains = []string{"x.example"} }, none},
		{"a blocked site", func(s *AppSettings) { s.BlockDomains = nil }, both},
		{"the order of the lists", func(s *AppSettings) { s.RuleOrder = []string{"direct", "block", "proxy"} }, both},
		{"JSON rules", func(s *AppSettings) {
			s.RulesJSONEnabled, s.RulesJSON = true, `[{"domain":["c.example"],"outboundTag":"direct"}]`
		}, both},
		{"JSON rules written but not on", func(s *AppSettings) { s.RulesJSON = `[{"domain":["c.example"],"outboundTag":"direct"}]` }, none},
		{"the routing mode", func(s *AppSettings) { s.RoutingMode = "only_selected" }, both},
		{"the mode it has, by name", func(s *AppSettings) { s.RoutingMode = "proxy_all" }, none},
		{"a list by its address, in a mode without lists", func(s *AppSettings) { s.BlocklistURLs = []string{"https://a.example/l.txt"} }, none},
		{"the Direct DNS", func(s *AppSettings) { s.DirectDNS = "9.9.9.9" }, tun},
		{"the MTU", func(s *AppSettings) { s.TUNMTU = 1400 }, tun},
		{"the local network", func(s *AppSettings) { s.BlockLAN = true }, "tun proxy/singbox"},
		{"the proxy's login", func(s *AppSettings) { s.SocksAuth, s.SocksUser, s.SocksPass = true, "u", "p" }, proxy},
		{"the fingerprint", func(s *AppSettings) { s.TLSFingerprint = "firefox" }, "tun/xray proxy/xray"},
		{"the theme", func(s *AppSettings) { s.Theme = "light" }, none},
		{"the kill-switch, which applies at once", func(s *AppSettings) { s.KillSwitch = false }, none},
	} {
		for _, mode := range []ConnMode{ModeTUN, ModeProxy} {
			for _, engine := range []string{"xray", "singbox"} {
				r := testRecipe(t, mode, engine)
				set := settingsNow()
				if r.outdated(&set) {
					t.Fatalf("%s, %s: behind with nothing changed", mode, engine)
				}
				c.edit(&set)
				where := strings.Fields(c.in)
				want := slices.Contains(where, string(mode)) || slices.Contains(where, string(mode)+"/"+engine)
				if got := r.outdated(&set); got != want {
					t.Errorf("%s in %s with %s: outdated = %v, want %v", c.name, mode, engine, got, want)
				}
			}
		}
	}
}

// On a computer that shares its connection everything goes through the VPN,
// whatever the rules, and a reconnect would not change that.
func TestASharedSessionIsNotLeftBehindByItsOwnRules(t *testing.T) {
	withProxySettings(t, func(s *AppSettings) {
		*s = defaultSettings()
		s.RoutingMode, s.DirectDomains = "only_selected", []string{"a.example"}
	})
	prev := uplinkForwards
	uplinkForwards = func() (bool, bool) { return true, true }
	defer func() { uplinkForwards = prev }()
	r := testRecipe(t, ModeTUN, "xray")
	set := settingsNow()
	if !r.session.Shared || r.outdated(&set) {
		t.Fatalf("shared = %v, and behind the settings it was made with", r.session.Shared)
	}
	set.DirectDomains = nil
	if r.outdated(&set) {
		t.Error("a site without VPN, which such a session has none of, leaves it behind")
	}
	set.BlockDomains = []string{"ads.example"}
	if !r.outdated(&set) {
		t.Error("a blocked site does not")
	}
}

func TestReconnectAppliesWhatHasChanged(t *testing.T) {
	withFakeEngines(t, fakeLink(fakeWorks, "works"), fakeLink(fakeSecond, "second"))
	log := &eventLog{}
	prev := Events
	Events = log
	t.Cleanup(func() { Events = prev })
	if !connectNow(plan(t, ModeProxy, 0)) {
		t.Fatal(state.conn.snap().ErrMsg)
	}
	first := state.conn.snap()
	if first.Outdated {
		t.Fatal("behind the settings from the start")
	}
	told := func() (n int) {
		log.mu.Lock()
		defer log.mu.Unlock()
		for _, ev := range log.types {
			if ev == "conn_update" {
				n++
			}
		}
		return n
	}

	before := told()
	change := func(patch map[string]any) {
		t.Helper()
		if _, _, err := ChangeSettings(patch); err != nil {
			t.Fatal(err)
		}
	}
	change(map[string]any{"direct_domains": []string{"a.example"}})
	if !state.conn.snap().Outdated || told() == before {
		t.Errorf("a new rule: outdated = %v, the window told: %v", state.conn.snap().Outdated, told() != before)
	}
	change(map[string]any{"direct_domains": []string{}})
	if state.conn.snap().Outdated {
		t.Error("taken back, and the session is still behind")
	}
	change(map[string]any{"socks_port": unusedPort(t)})
	if !state.conn.snap().Outdated {
		t.Error("another port: the session does not say so")
	}

	change(map[string]any{"direct_domains": []string{"a.example"}})
	if why := Reconnect(); why != "" {
		t.Fatal(why)
	}
	waitUntil(t, "reconnected", 8*time.Second, func() bool {
		cs := state.conn.snap()
		return cs.Status == ConnConnected && cs.Session != first.Session && !cs.Checking
	})
	cs := state.conn.snap()
	if cs.ConnRaw != first.ConnRaw || cs.Mode != first.Mode || cs.ConnTab != first.ConnTab || cs.Outdated {
		t.Errorf("after it: %+v", cs)
	}
	if !slices.Contains(state.conn.startedWith.recipe.session.Direct, "a.example") {
		t.Error("the new session is without the rule")
	}
	if got := serverNow(t); got != fakeWorks {
		t.Errorf("a connection goes to %q", got)
	}
}

// A connection of AUTO's stays AUTO's: it would not leave a slow server any
// more. And a row that has left its tab is no reason not to reconnect.
func TestReconnectKeepsWhoseConnectionItIs(t *testing.T) {
	withFakeEngines(t, fakeLink(fakeWorks, "entry"), fakeLink(fakeSecond, "exit"))
	if !connectNow(plan(t, ModeProxy, 0, 1)) {
		t.Fatal(state.conn.snap().ErrMsg)
	}
	for _, auto := range []bool{true, false} {
		was := state.conn.snap()
		autoSession.Store(0)
		if auto {
			autoSession.Store(was.Session)
		} else {
			state.mu.Lock()
			state.tabEntries["connect-t"] = nil
			state.mu.Unlock()
		}
		if why := Reconnect(); why != "" {
			t.Fatal(why)
		}
		waitUntil(t, "reconnected", 8*time.Second, func() bool {
			cs := state.conn.snap()
			return cs.Status == ConnConnected && cs.Session != was.Session && !cs.Checking
		})
		waitUntil(t, "the attempt is over", 3*time.Second, func() bool {
			if !state.conn.actionMu.TryLock() {
				return false
			}
			state.conn.actionMu.Unlock()
			return true
		})
		cs := state.conn.snap()
		if autoOwns(cs) != auto || !slices.Equal(cs.ChainRaws, was.ChainRaws) || cs.EntryName != was.EntryName {
			t.Errorf("AUTO's before: %v; after: %v, %q", auto, autoOwns(cs), cs.EntryName)
		}
	}
	Disconnect()
	waitForStatus(t, ConnIdle, 4*time.Second)
	if why := Reconnect(); why != "" || state.conn.snap().Status != ConnIdle {
		t.Error("with nothing connected, something was")
	}
}

// Comparing builds the configurations twice, and is asked at every change.
func BenchmarkOutdated(b *testing.B) {
	settingsMu.Lock()
	saved := appSettings
	for i := range 5000 {
		appSettings.DirectDomains = append(appSettings.DirectDomains, fmt.Sprintf("site%d.example", i))
	}
	settingsMu.Unlock()
	defer func() { settingsMu.Lock(); appSettings = saved; settingsMu.Unlock() }()
	p := &connPlan{mode: ModeTUN, engine: "xray", nodes: []*link.Node{configNode("xray")}}
	r := p.recipe(tunSession())
	set := settingsNow()
	for b.Loop() {
		r.outdated(&set)
	}
}

// A list by its address is downloaded when a connection starts, so adding one is
// a change before there is anything of it to put in a configuration.
func TestAListNotDownloadedYetWaitsForAReconnect(t *testing.T) {
	withProxySettings(t, func(s *AppSettings) {
		*s = defaultSettings()
		s.RoutingMode = "only_selected"
	})
	r := testRecipe(t, ModeProxy, "xray")
	set := settingsNow()
	set.BlocklistURLs = []string{"https://a.example/l.txt"}
	if !r.outdated(&set) {
		t.Error("the new list leaves the session as it was")
	}
	set.BlocklistURLsDisabled = true
	if r.outdated(&set) {
		t.Error("switched off, it does not")
	}
}
