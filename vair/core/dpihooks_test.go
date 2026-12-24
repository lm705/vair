package core

import (
	"reflect"
	"slices"
	"testing"

	"vair/internal/dpi"
)

// Every setting of the bypass reaches it, and a list keeps "never chosen" (nil)
// apart from "chose nothing": the first stands for the sets' defaults, the
// second is the user's own and stays empty.
func TestTheBypassGetsItsSettings(t *testing.T) {
	var s AppSettings
	if d := s.dpiSettings(); d.Services != nil || d.PickSets != nil || d.PickSites != nil || !d.GameFilter {
		t.Errorf("nothing ever chosen: %+v", d)
	}
	s.DPIServices, s.DPIPickSets, s.DPIPickSites = []string{}, []string{}, []string{}
	if d := s.dpiSettings(); d.Services == nil || d.PickSets == nil || d.PickSites == nil {
		t.Errorf("a cleared list became one never chosen: %+v", d)
	}

	game := true
	s = AppSettings{
		DPIStartWithApp: true, DPISitesOff: true, DPIPreset: "p", DPIServices: []string{"a"}, DPIDomains: []string{"b"},
		DPISubnets: []string{"c"}, DPIGameFilter: &game, DPIFallback: true, DPIDNS: " google ", DPIVPN: true,
		DPIVPNStrategy: "t", DPIVPNQUIC: "q", DPIVPNWireGuard: "w", DPIPickSets: []string{"d"}, DPIPickSites: []string{"e"},
	}
	d := s.dpiSettings()
	v := reflect.ValueOf(d)
	for i := range v.NumField() {
		if v.Field(i).IsZero() {
			t.Errorf("%s does not reach the bypass", v.Type().Field(i).Name)
		}
	}
	if d.DNS != "google" {
		t.Errorf("DNS %q", d.DNS)
	}
	d.Domains[0] = "changed"
	if s.DPIDomains[0] != "b" {
		t.Error("the bypass's copy shares its lists with the settings")
	}
	game = false
	if s.dpiSettings().GameFilter {
		t.Error("the game filter turned off is on")
	}
}

// What the bypass changes itself is stored and shown to the windows; nothing
// else of the settings moves.
func TestTheBypassStoresItsOwnChanges(t *testing.T) {

	withProxySettings(t, func(s *AppSettings) {
		s.DPIDomains, s.DPISitesOff, s.DPIPreset = []string{"example.org"}, false, "old"
	})
	old, now := dpi.Change(func(s *dpi.Settings) {
		s.SitesOff, s.VPN, s.Preset = true, true, "new"
		s.VPNStrategy, s.VPNQUIC, s.VPNWireGuard = "t", "q", "w"
	})
	if old.Preset != "old" || old.SitesOff || now.Preset != "new" || !now.VPN {
		t.Errorf("before %+v, after %+v", old, now)
	}
	settingsMu.RLock()
	s := appSettings
	settingsMu.RUnlock()
	if !s.DPISitesOff || !s.DPIVPN || s.DPIPreset != "new" || s.DPIVPNStrategy != "t" || s.DPIVPNQUIC != "q" || s.DPIVPNWireGuard != "w" {
		t.Errorf("stored: %+v", s.dpiSettings())
	}
	if !slices.Equal(s.DPIDomains, []string{"example.org"}) || s.DPIGameFilter != nil {
		t.Errorf("a choice the bypass did not make was written: %v, %v", s.DPIDomains, s.DPIGameFilter)
	}
}
