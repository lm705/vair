package core

import (
	"encoding/json"
	"strings"
	"testing"
)

// The bypass sites' names go to DoH by address, straight from the machine —
// they leave around the tunnel, so their names do too; Direct DNS only when the
// user chose it. With FakeIP on and off, and in the direct-by-default modes,
// which sent them to Direct DNS in plain — seen on the wire from outside the VM,
// discord.com asked of 77.88.8.8 over UDP.
func TestDPINamesResolveOverDoH(t *testing.T) {
	settingsMu.Lock()
	saved := appSettings
	appSettings.RoutingMode = "proxy_all"
	appSettings.FakeIPDisabled = true
	appSettings.IPv6Mode = "blocked"
	appSettings.DPIDNS = ""
	settingsMu.Unlock()
	dpi.Lock()
	prevRun := dpi.run
	dpi.run.on = true
	dpi.run.routed = []string{"discord.com"}
	dpi.Unlock()
	t.Cleanup(func() {
		settingsMu.Lock()
		appSettings = saved
		settingsMu.Unlock()
		dpi.Lock()
		dpi.run = prevRun
		dpi.Unlock()
	})

	serverFor := func(dns map[string]interface{}) (rule string, srv map[string]interface{}) {
		for _, r := range dns["rules"].([]interface{}) {
			if b, _ := json.Marshal(r); strings.Contains(string(b), "discord.com") {
				rule, _ = r.(map[string]interface{})["server"].(string)
				break
			}
		}
		for _, s := range dns["servers"].([]interface{}) {
			if m := s.(map[string]interface{}); m["tag"] == rule {
				srv = m
			}
		}
		return
	}

	for _, fake := range []bool{false, true} {
		rule, srv := serverFor(buildDNSBlock(true, fake))
		if rule != "dns-dpi" || srv["type"] != "https" || srv["server"] != "9.9.9.9" || srv["detour"] != nil {
			t.Errorf("fakeip=%v default: rule %q, server %v; want dns-dpi, DoH to Quad9 (9.9.9.9) with no detour", fake, rule, srv)
		}
	}
	settingsMu.Lock()
	appSettings.DPIDNS = "google"
	settingsMu.Unlock()
	if _, srv := serverFor(buildDNSBlock(true, true)); srv["server"] != "8.8.8.8" {
		t.Errorf("google: server %v", srv)
	}
	settingsMu.Lock()
	appSettings.DPIDNS = "direct"
	settingsMu.Unlock()
	if rule, _ := serverFor(buildDNSBlock(true, true)); rule != "dns-direct" {
		t.Errorf("direct: rule %q, want dns-direct", rule)
	}

	settingsMu.Lock()
	appSettings.DPIDNS = ""
	settingsMu.Unlock()
	rule, srv := serverFor(listOnlyDNS())
	if rule != "dns-dpi" || srv["type"] != "https" || srv["server"] != "9.9.9.9" {
		t.Errorf("direct-default: rule %q, server %v; want dns-dpi, DoH to Quad9 (9.9.9.9)", rule, srv)
	}
	settingsMu.Lock()
	appSettings.DPIDNS = "direct"
	settingsMu.Unlock()
	if rule, _ = serverFor(listOnlyDNS()); rule != "dns-direct" {
		t.Errorf("direct-default with Direct DNS chosen: rule %q", rule)
	}
}

// A settings file from a 3.0.0 test build that had SPLIT selected comes up on
// TUN: the mode is gone, and the pill, AUTO and "remember last" must not be
// left pointing at it.
func TestSavedSplitModeBecomesTUN(t *testing.T) {
	s := AppSettings{SettingsRev: settingsRev, SelectedMode: "split", AutoMode: "split", LastConnectedMode: "tun"}
	if !migrateSettings(&s) {
		t.Error("the migration did not report a change, so the file would keep saying split")
	}
	if s.SelectedMode != "tun" || s.AutoMode != "tun" || s.LastConnectedMode != "tun" {
		t.Errorf("modes after the migration: selected %q, auto %q, last %q", s.SelectedMode, s.AutoMode, s.LastConnectedMode)
	}
	if migrateSettings(&s) {
		t.Error("a second pass changed something again")
	}
	old := AppSettings{SelectedMode: "split"}
	migrateSettings(&old)
	if old.SelectedMode != "tun" || old.SettingsRev != settingsRev {
		t.Errorf("an older file: selected %q, revision %d", old.SelectedMode, old.SettingsRev)
	}
}
