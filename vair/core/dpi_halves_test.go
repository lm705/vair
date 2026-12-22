package core

import (
	"reflect"
	"testing"

	"vair/helper/api"
)

func halvesManifest() api.DPIManifest {
	return api.DPIManifest{
		Presets: []api.DPIItem{{ID: "general", Game: true}},
		Services: []api.DPIItem{
			{ID: "discord", Default: true, Check: []string{"https://discord.com/"}},
			{ID: "youtube", Check: []string{"https://www.youtube.com/"}},
		},
	}
}

// The sites' half off: the engine is started with no sites at all (the VPN
// servers only), while the panel still reads the sites as chosen.
func TestTheSitesHalfOffLeavesTheEngineNoSites(t *testing.T) {
	withProxySettings(t, func(s *AppSettings) {
		s.DPIPreset, s.DPIServices, s.DPIDomains = "general", []string{"youtube"}, []string{"meduza.io"}
		s.DPISitesOff = true
	})
	m := halvesManifest()
	p := planDPI(m)
	if len(p.services) != 0 || len(p.own) != 0 || p.game {
		t.Errorf("sites' half off, yet the start has services %v, own %v, game %v", p.services, p.own, p.game)
	}
	if p.services == nil {
		t.Error("an off half must be an empty list, not nil: nil would bring back the default sets")
	}
	sel, over := planDPISelection(m)
	if over || !reflect.DeepEqual(sel.services, []string{"youtube"}) || !reflect.DeepEqual(sel.own, []string{"meduza.io"}) {
		t.Errorf("the selection the panel shows = %v / %v, want the chosen youtube / meduza.io", sel.services, sel.own)
	}

	withProxySettings(t, func(s *AppSettings) { s.DPISitesOff = false })
	if p := planDPI(m); !reflect.DeepEqual(p.services, []string{"youtube"}) || !p.game {
		t.Errorf("sites' half on: services %v game %v", p.services, p.game)
	}
}

// What the picker checks: as the bypass until chosen; its own choice after,
// including a site the bypass does not cover — and the engine's passes work
// on exactly that (pickSites), whatever the bypass's halves are.
func TestThePickerChecksItsOwnChoice(t *testing.T) {
	withProxySettings(t, func(s *AppSettings) {
		s.DPIServices, s.DPIDomains = []string{"discord"}, []string{"meduza.io"}
		s.DPIPickSets, s.DPIPickSites = nil, nil
	})
	m := halvesManifest()
	sets, sites := dpiPickChoice(m)
	if !reflect.DeepEqual(sets, []string{"discord"}) || !reflect.DeepEqual(sites, []string{"meduza.io"}) {
		t.Errorf("never chosen: %v / %v, want the bypass's discord / meduza.io", sets, sites)
	}

	withProxySettings(t, func(s *AppSettings) {
		s.DPIPickSets, s.DPIPickSites = []string{"youtube", "gone"}, []string{"https://example.org/x", "1.2.3.4"}
		s.DPISitesOff = true
	})
	sets, sites = dpiPickChoice(m)
	if !reflect.DeepEqual(sets, []string{"youtube"}) || !reflect.DeepEqual(sites, []string{"example.org"}) {
		t.Errorf("chosen: %v / %v, want youtube / example.org (unknown set and an address left out)", sets, sites)
	}

	pickSites.Lock()
	pickSites.on, pickSites.services, pickSites.own = true, sets, sites
	pickSites.Unlock()
	t.Cleanup(func() { pickSites.Lock(); pickSites.on = false; pickSites.Unlock() })
	p := planDPI(m)
	if !reflect.DeepEqual(p.services, []string{"youtube"}) || !reflect.DeepEqual(p.own, []string{"example.org"}) {
		t.Errorf("a picker pass runs on %v / %v, want what it checks", p.services, p.own)
	}
}
