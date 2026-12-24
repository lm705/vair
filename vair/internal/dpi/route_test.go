package dpi

import (
	"strconv"
	"testing"

	"vair/helper/api"
)

// The sites go around the VPN while the engine is up, and only then.
func TestDPIRoutedDomainsFollowTheEngine(t *testing.T) {
	withSettings(t, func(s *Settings) { s.Domains = []string{"youtube.com"} })
	withRunning(t, nil)
	if got := RoutedSites(); got != nil {
		t.Fatalf("sites routed with no engine running: %v", got)
	}
	if RoutedSig() != "" {
		t.Error("a signature with nothing routed")
	}

	withRunning(t, []string{"youtube.com", "discord.com"})
	got := RoutedSites()
	if len(got) != 2 || got[0] != "youtube.com" || got[1] != "discord.com" {
		t.Fatalf("routed sites = %v", got)
	}
	if RoutedSig() == "" {
		t.Error("no signature while sites are routed")
	}
}

// What a start runs with: a preset the sets still have, the sets' defaults when
// nothing was ever chosen, the user's sites as bare names, and the game filter
// only on a preset that has a game section.
func TestPlanDPI(t *testing.T) {
	m := api.DPIManifest{
		Presets:  []api.DPIItem{{ID: "general"}, {ID: "voice", Game: true}},
		Services: []api.DPIItem{{ID: "discord", Default: true}, {ID: "youtube"}},
	}
	set := func(preset string, services, domains []string, game bool) {
		withSettings(t, func(s *Settings) {
			s.Preset, s.Services, s.Domains, s.GameFilter = preset, services, domains, game
		})
	}

	// A fresh install: nothing chosen.
	set("", nil, nil, false)
	p := planStart(m)
	if p.preset != "general" || len(p.services) != 1 || p.services[0] != "discord" || p.game {
		t.Errorf("fresh plan = %+v", p)
	}
	// A preset from older sets; a port condition, a pasted address, a wildcard, an
	// address and a duplicate among the sites.
	set("test", []string{"youtube"}, []string{"port:443", "https://Meduza.io/feature", "*.rutracker.org", "10.0.0.1", "meduza.io", " "}, true)
	p = planStart(m)
	if p.preset != "general" {
		t.Errorf("stale preset planned as %q", p.preset)
	}
	if len(p.own) != 2 || p.own[0] != "meduza.io" || p.own[1] != "rutracker.org" {
		t.Errorf("own sites = %v, want [meduza.io rutracker.org]", p.own)
	}
	if p.game {
		t.Error("the game filter is planned on a preset with no game section")
	}
	// The game filter holds where the preset has the section.
	set("voice", []string{}, nil, true)
	p = planStart(m)
	if !p.game || p.preset != "voice" {
		t.Errorf("voice plan = %+v", p)
	}
	if p.services == nil || len(p.services) != 0 {
		t.Errorf("a cleared selection was replaced: %v", p.services)
	}
}

// The servers kept out of interception: recent ones last, bounded, addresses
// only — and noting one never starts anything while the bypass is off.
func TestNoteVPNServers(t *testing.T) {
	bypass.Lock()
	old := bypass.servers
	bypass.servers = nil
	bypass.Unlock()
	t.Cleanup(func() { bypass.Lock(); bypass.servers = old; bypass.Unlock() })
	withRunning(t, nil)

	NoteServers("203.0.113.7", "not-an-address.example", "127.0.0.1", "")
	NoteServers("2001:db8::1")
	NoteServers("203.0.113.7") // seen again: moves to the end, no duplicate
	got := excludedServers()
	if len(got) != 2 || got[0] != "2001:db8::1" || got[1] != "203.0.113.7" {
		t.Fatalf("servers = %v", got)
	}
	for i := 0; i < serversKept+5; i++ {
		NoteServers("198.51.100." + strconv.Itoa(i+1))
	}
	got = excludedServers()
	if len(got) != serversKept {
		t.Fatalf("kept %d servers, want %d", len(got), serversKept)
	}
	if got[len(got)-1] != "198.51.100."+strconv.Itoa(serversKept+5) {
		t.Errorf("the latest server is not last: %v", got)
	}
	if restartQueued.Load() {
		t.Error("a restart was queued with the bypass off")
	}
}
