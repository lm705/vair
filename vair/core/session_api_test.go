package core

import (
	"encoding/base64"
	"strings"
	"testing"
)

// The panel exists to answer what the RUNNING session is made of, which the
// settings dialog cannot: nearly everything in it applies from the next
// connection. So a setting changed mid-session has to show as both — what the
// tunnel is running with, and what the settings now say.
func TestTheSessionPanelSeparatesWhatIsRunningFromWhatIsSet(t *testing.T) {
	settingsMu.Lock()
	prev := appSettings
	appSettings.RoutingMode = "proxy_all"
	appSettings.KillSwitch = true
	appSettings.DNSLeakProtection = true
	appSettings.SelectedMode = "tun"
	appSettings.TUNStack = "gvisor"
	settingsMu.Unlock()
	t.Cleanup(func() {
		settingsMu.Lock()
		appSettings = prev
		settingsMu.Unlock()
	})

	cm := state.conn
	cm.mu.Lock()
	prevState, prevFacts := cm.state, cm.startedWith
	cm.state = ConnState{Status: ConnConnected, Mode: ModeTUN, EntryName: "Test node"}
	cm.startedWith = captureSessionFacts("sing-box")
	cm.mu.Unlock()
	t.Cleanup(func() {
		cm.mu.Lock()
		cm.state, cm.startedWith = prevState, prevFacts
		cm.mu.Unlock()
	})

	find := func(info SessionInfoDTO, label string) (SessionFactRow, bool) {
		for _, rows := range info.Rows {
			for _, r := range rows {
				if r.Label == label {
					return r, true
				}
			}
		}
		return SessionFactRow{}, false
	}

	// Nothing has changed yet: every line is simply what is running.
	info := SessionInfo()
	if !info.Connected {
		t.Fatal("a live session is reported as not connected")
	}
	if r, ok := find(info, "Mode"); !ok || r.Value != "TUN" {
		t.Errorf("mode row = %+v, want the running mode", r)
	}
	if r, _ := find(info, "Kill-switch"); r.Now != "" {
		t.Errorf("kill-switch says the settings differ (%q) when nothing was changed", r.Now)
	}

	// The user changes two settings while connected. The routing mode reaches
	// the engine only with the next connection, and the panel has to say exactly
	// that; the kill-switch takes effect at once, so its row is simply the new
	// value — an "on, now off" there would claim a block that is gone.
	settingsMu.Lock()
	appSettings.RoutingMode = "only_blocked"
	appSettings.KillSwitch = false
	settingsMu.Unlock()

	info = SessionInfo()
	if r, _ := find(info, "Kill-switch"); r.Value != "off" || r.Now != "" {
		t.Errorf("kill-switch = %+v, want off and nothing beside it", r)
	}
	rows := info.Rows[1] // Routing
	if rows[0].Value != "proxy_all" || rows[0].Now != "only_blocked" {
		t.Errorf("routing = %+v, want the running mode with the changed setting beside it", rows[0])
	}
	// The stack was not touched, so it must not be marked as changed.
	if r, _ := find(info, "TCP/IP stack"); r.Now != "" {
		t.Errorf("stack says the settings differ (%q) when they do not", r.Now)
	}

	// Disconnected, there is nothing to disagree with: the panel describes what
	// the settings would produce and marks nothing as changed.
	cm.mu.Lock()
	cm.state = ConnState{Status: ConnIdle}
	cm.startedWith = nil
	cm.mu.Unlock()
	info = SessionInfo()
	if info.Connected {
		t.Error("an idle program reports a live session")
	}
	if r, _ := find(info, "Kill-switch"); r.Value != "off" || r.Now != "" {
		t.Errorf("kill-switch while idle = %+v, want what the settings say and nothing beside it", r)
	}
}

// Under the proxy kill-switch xray asks the Direct DNS itself, and the panel
// went on naming the system resolver.
func TestThePanelNamesTheResolverOfAProxySession(t *testing.T) {
	settingsMu.Lock()
	prev := appSettings
	appSettings.DirectDNS = "77.88.8.1"
	settingsMu.Unlock()
	cm := state.conn
	t.Cleanup(func() {
		settingsMu.Lock()
		appSettings = prev
		settingsMu.Unlock()
		cm.mu.Lock()
		cm.state, cm.startedWith = ConnState{Status: ConnIdle}, nil
		cm.mu.Unlock()
	})
	for _, tc := range []struct {
		engine string
		block  bool
		want   string
	}{
		{"xray", true, "77.88.8.1"},
		{"xray", false, "system resolver"},
		{"sing-box", true, "77.88.8.1"},
		{"sing-box", false, "system resolver"},
	} {
		if tc.block && !proxyBlockStopsSystemDNS {
			tc.want = "system resolver"
		}
		settingsMu.Lock()
		appSettings.ProxyKillSwitch = tc.block
		settingsMu.Unlock()
		facts := captureSessionFacts(tc.engine)
		cm.mu.Lock()
		cm.state, cm.startedWith = ConnState{Status: ConnConnected, Mode: ModeProxy}, facts
		cm.mu.Unlock()
		got := ""
		for _, group := range SessionInfo().Rows {
			for _, r := range group {
				if r.Label == "Sites outside the proxy" {
					got = r.Value
				}
			}
		}
		if got != tc.want {
			t.Errorf("%s, block %v: %q, want %q", tc.engine, tc.block, got, tc.want)
		}
	}
}

// The panel says who looks up the sites behind the proxy: the VPN server, or for
// a WireGuard one, which is sent packets and no names, the Remote DNS.
func TestThePanelSaysWhoLooksUpTheSitesBehindTheProxy(t *testing.T) {
	key := strings.Repeat("A", 43) + "="
	cm := state.conn
	t.Cleanup(func() {
		cm.mu.Lock()
		cm.state, cm.startedWith = ConnState{Status: ConnIdle}, nil
		cm.mu.Unlock()
	})
	withProxySettings(t, func(s *AppSettings) { s.RemoteDNS = "https://9.9.9.9/dns-query" })
	fromJSON := func(outbound string) string {
		return "vair-json://" + base64.RawURLEncoding.EncodeToString([]byte(outbound)) + "#x"
	}
	for raw, want := range map[string]string{
		"hysteria2://secret@192.0.2.1:443?sni=example.org":                                                                                             "the VPN server",
		"wireguard://" + key + "@192.0.2.1:51820?publickey=" + key + "&address=10.0.0.2/32":                                                            "https://9.9.9.9/dns-query",
		fromJSON(`{"protocol":"wireguard","settings":{"secretKey":"` + key + `","peers":[{"endpoint":"192.0.2.1:51820","publicKey":"` + key + `"}]}}`): "a DNS server behind the VPN",
	} {
		facts := captureSessionFacts("")
		facts.SiteNames = siteNames(mustNode(t, raw))
		cm.mu.Lock()
		cm.state, cm.startedWith = ConnState{Status: ConnConnected, Mode: ModeProxy}, facts
		cm.mu.Unlock()
		got := ""
		for _, group := range SessionInfo().Rows {
			for _, r := range group {
				if r.Label == "Sites through the proxy" {
					got = r.Value
				}
			}
		}
		if got != want {
			t.Errorf("%.12s: %q, want %q", raw, got, want)
		}
	}
}
