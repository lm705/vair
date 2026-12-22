package core

import (
	"encoding/json"
	"testing"

	"vair/internal/enginecfg"

	"vair/internal/osutil"
)

// A settings save carries the whole object from the copy a window loaded. The
// fields the program keeps itself must survive a save made from an older copy.
func TestASettingsSaveDoesNotRewindWhatTheProgramKeeps(t *testing.T) {
	dir := t.TempDir()
	oldRoot := osutil.SetAppRootForTest(dir)
	defer osutil.SetAppRootForTest(oldRoot)
	settingsMu.Lock()
	prev := appSettings
	settingsMu.Unlock()
	defer func() {
		settingsMu.Lock()
		appSettings = prev
		settingsMu.Unlock()
	}()

	// The copy a window loaded before any of the program's own changes.
	stale := GetSettings()
	stale.Favorites, stale.LastSessionActive, stale.SelectedMode = nil, false, "proxy"
	stale.LastConnectedRaw, stale.RemoteToken = "vless://old", "old-key"

	// What the program then recorded on its own.
	settingsMu.Lock()
	appSettings.Favorites = []string{"vless://starred"}
	appSettings.LastSessionActive = true
	appSettings.SelectedMode = "tun"
	appSettings.LastConnectedRaw = "vless://new"
	appSettings.RemoteToken = "new-key"
	settingsMu.Unlock()

	// The user changes one setting in that window.
	stale.Theme = "light"
	got := SetSettings(stale)

	if got.Theme != "light" {
		t.Error("the setting the user changed was not applied")
	}
	if len(got.Favorites) != 1 || !got.LastSessionActive || got.SelectedMode != "tun" ||
		got.LastConnectedRaw != "vless://new" || got.RemoteToken != "new-key" {
		t.Errorf("the save rewound the program's own record: favorites %v, session %v, mode %q, last %q, key %q",
			got.Favorites, got.LastSessionActive, got.SelectedMode, got.LastConnectedRaw, got.RemoteToken)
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
