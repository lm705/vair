package core

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"

	"vair/internal/enginecfg"
)

// Two windows change settings: each change is of what it names, and the other
// window's, made since this one loaded its copy, stays.
func TestAChangeIsOfTheSettingsItNames(t *testing.T) {
	isolateSettings(t)
	settingsMu.Lock()
	appSettings.Theme, appSettings.HttpPort, appSettings.DNSLeakProtection = "dark", 2080, true
	appSettings.TunnelCheckURL = "https://example.com/204"
	settingsMu.Unlock()
	was, now, err := ChangeSettings(map[string]any{"theme": "light", "ping_concurrency": float64(7)})
	if err != nil {
		t.Fatal(err)
	}
	if was.Theme != "dark" || now.Theme != "light" || now.PingConcurrency != 7 {
		t.Errorf("theme %q to %q, pings %d", was.Theme, now.Theme, now.PingConcurrency)
	}
	if now.HttpPort != 2080 || !now.DNSLeakProtection || now.TunnelCheckURL != "https://example.com/204" {
		t.Errorf("the others: port %d, leak protection %v, address %q", now.HttpPort, now.DNSLeakProtection, now.TunnelCheckURL)
	}
	// Taken away: the setting is as if it was never set.
	if _, now, _ = ChangeSettings(map[string]any{"tunnel_check_url": nil}); now.TunnelCheckURL != "" {
		t.Errorf("cleared, it is %q", now.TunnelCheckURL)
	}
	// One that cannot be read changes nothing.
	if _, now, err = ChangeSettings(map[string]any{"theme": "dark", "http_port": "x"}); err == nil || now.Theme != "light" {
		t.Errorf("a wrong type: %v, theme %q", err, now.Theme)
	}
}

// What the program keeps itself is not a window's to change.
func TestAWindowDoesNotChangeWhatTheProgramKeeps(t *testing.T) {
	isolateSettings(t)
	settingsMu.Lock()
	appSettings.Favorites = []string{"vless://starred"}
	appSettings.LastSessionActive = true
	appSettings.SelectedMode = "tun"
	appSettings.LastConnectedRaw = "vless://new"
	appSettings.RemoteToken = "new-key"
	settingsMu.Unlock()
	_, got, err := ChangeSettings(map[string]any{
		"favorites": nil, "last_session_active": false, "selected_mode": "proxy",
		"last_connected_raw": "vless://old", "remote_token": "old-key",
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(got.Favorites) != 1 || !got.LastSessionActive || got.SelectedMode != "tun" ||
		got.LastConnectedRaw != "vless://new" || got.RemoteToken != "new-key" {
		t.Errorf("favorites %v, session %v, mode %q, last %q, key %q",
			got.Favorites, got.LastSessionActive, got.SelectedMode, got.LastConnectedRaw, got.RemoteToken)
	}
}

// Every setting has a name a window can change it by, and no two share one.
func TestEverySettingHasAName(t *testing.T) {
	seen := map[string]bool{}
	typ := reflect.TypeOf(AppSettings{})
	for i := range typ.NumField() {
		name, _, _ := strings.Cut(typ.Field(i).Tag.Get("json"), ",")
		if name == "" || name == "-" || seen[name] {
			t.Errorf("%s is named %q", typ.Field(i).Name, name)
		}
		seen[name] = true
	}
}

// The proxy never takes the port of remote access, its own defaults included.
func TestProxyPortsAreFree(t *testing.T) {
	for _, c := range []struct {
		http, socks, remote int
		ok                  bool
	}{
		{0, 0, 0, true}, {2080, 2081, 0, true}, {2080, 2080, 0, false}, {70000, 0, 0, false},
		{0, 0, connHTTPPort, true}, {0, 0, connSOCKSPort, true}, {2080, 0, 2080, false},
		{connSOCKSPort, 0, 0, true}, {0, connHTTPPort, 0, false},
	} {
		s := AppSettings{HttpPort: c.http, SocksPort: c.socks, RemotePort: c.remote}
		h, sp, ok := s.proxyPorts()
		if h == sp || h == webPort || sp == webPort || h == c.remote || sp == c.remote || ok != c.ok {
			t.Errorf("%+v: %d and %d, %v", c, h, sp, ok)
		}
	}
}

// IPv6 cannot run on a link under 1280: a smaller MTU with IPv6 in the tunnel
// stopped the tunnel from starting at all.
func TestTheMTUIsRaisedForIPv6InTheTunnel(t *testing.T) {
	cases := []struct {
		mtu  int
		mode string
		want int
	}{
		{1200, enginecfg.IPv6Blocked, 1280}, {1200, enginecfg.IPv6Tunnel, 1280}, {1200, enginecfg.IPv6Direct, 1200},
		{1500, enginecfg.IPv6Blocked, 1500}, {0, enginecfg.IPv6Blocked, 9000}, {10000, enginecfg.IPv6Direct, 9000},
	}
	for _, c := range cases {
		if got := effectiveMTU(c.mtu, c.mode); got != c.want {
			t.Errorf("MTU %d with IPv6 %q: %d, want %d", c.mtu, c.mode, got, c.want)
		}
	}
}

// Descriptions are hidden by default, and a user who turns them on keeps them
// on: the explicit false is written down and read back over the default.
func TestDescriptionsAreHiddenByDefaultAndShowingThemSticks(t *testing.T) {
	settingsMu.Lock()
	prev := appSettings
	settingsMu.Unlock()
	defer func() {
		settingsMu.Lock()
		appSettings = prev
		settingsMu.Unlock()
	}()
	// A settings file from before the change, without the field: the default.
	s, err := decodeSettings([]byte(`{"language":"ru"}`))
	if err != nil || !s.HideHints {
		t.Fatalf("no hide_hints in the file: HideHints = %v (err %v), want true", s.HideHints, err)
	}
	// Turned on, saved, read back.
	s.HideHints = false
	data, _ := json.Marshal(s)
	back, err := decodeSettings(data)
	if err != nil || back.HideHints {
		t.Errorf("descriptions turned on did not survive a save: HideHints = %v (err %v)", back.HideHints, err)
	}
}
