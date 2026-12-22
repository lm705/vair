package core

import (
	"reflect"
	"testing"
	"time"
)

// withFallbackState sets the fallback's state for a test and restores it after.
func withFallbackState(t *testing.T, key string, via map[string]bool) {
	t.Helper()
	dpiFB.Lock()
	old := struct {
		via         map[string]bool
		fails, oks  map[string]int
		key, note   string
		next, check time.Time
	}{dpiFB.via, dpiFB.fails, dpiFB.oks, dpiFB.runKey, dpiFB.note, dpiFB.next, dpiFB.checked}
	dpiFB.via, dpiFB.fails, dpiFB.oks = via, map[string]int{}, map[string]int{}
	dpiFB.runKey, dpiFB.note, dpiFB.busy = key, "", false
	dpiFB.Unlock()
	t.Cleanup(func() {
		dpiFB.Lock()
		dpiFB.via, dpiFB.fails, dpiFB.oks = old.via, old.fails, old.oks
		dpiFB.runKey, dpiFB.note, dpiFB.next, dpiFB.checked = old.key, old.note, old.next, old.check
		dpiFB.busy = false
		dpiFB.Unlock()
	})
}

// A set the fallback took out leaves the routes — its sites only: one a set
// still bypassed also names stays — and the session's signature changes, so a
// live connection knows its routes are stale.
func TestFallenSetLeavesTheRoutes(t *testing.T) {
	routed := []string{"mine.example", "discord.com", "discord.media", "youtube.com", "googlevideo.com", "shared.example"}
	withDPIRunning(t, routed)
	dpi.Lock()
	dpi.run.bySet = map[string][]string{
		dpiOwnSet: {"mine.example", "shared.example"},
		"discord": {"discord.com", "discord.media"},
		"youtube": {"youtube.com", "googlevideo.com", "shared.example"},
	}
	dpi.Unlock()

	withFallbackState(t, "k", nil)
	plain := dpiRoutedSig()
	if got := dpiRoutedDomains(); !reflect.DeepEqual(got, routed) {
		t.Fatalf("no set fallen: routed = %v", got)
	}

	withFallbackState(t, "k", map[string]bool{"youtube": true})
	want := []string{"mine.example", "discord.com", "discord.media", "shared.example"}
	if got := dpiRoutedDomains(); !reflect.DeepEqual(got, want) {
		t.Errorf("youtube fallen: routed = %v, want %v", got, want)
	}
	if dpiRoutedSig() == plain {
		t.Error("the signature does not change when a set falls back")
	}
	// Discord's voice follows its voice servers' names out of the bypass.
	withFallbackState(t, "k", map[string]bool{"discord": true})
	for _, r := range singboxRoutingRules(true) {
		if m := r.(map[string]interface{}); m["port_range"] != nil && m["outbound"] == "direct" {
			t.Errorf("Discord fell back, its voice still goes around the VPN: %v", m)
		}
	}
}

// Two failures in a row send a set through the VPN, two successes bring it
// back; a round that reached no resolver counts for nothing; a round for a run
// that has changed since is dropped.
func TestFallbackCountsRounds(t *testing.T) {
	withFallbackState(t, "k", nil)
	now := time.Now()
	via := func() map[string]bool { return dpiFallbackVia() }

	if dpiFallbackRecord("k", map[string]bool{"youtube": false, "discord": true}, true, now) {
		t.Fatal("one failure moved a set")
	}
	if dpiFB.next.Sub(now) != dpiFBConfirm {
		t.Errorf("after a first failure the next round is in %v, want %v", dpiFB.next.Sub(now), dpiFBConfirm)
	}
	// The network around the tunnel is down: not a failure of the bypass.
	if dpiFallbackRecord("k", map[string]bool{"youtube": false, "discord": false}, false, now) {
		t.Fatal("an unreachable round moved a set")
	}
	if dpiFB.note != dpiFBNoteNetwork {
		t.Errorf("note = %q", dpiFB.note)
	}
	if !dpiFallbackRecord("k", map[string]bool{"youtube": false, "discord": true}, true, now) || !via()["youtube"] || via()["discord"] {
		t.Fatalf("a second failure did not send youtube alone through the VPN: %v", via())
	}
	if dpiFallbackRecord("k", map[string]bool{"youtube": true, "discord": true}, true, now) {
		t.Fatal("one success brought youtube back")
	}
	if dpiFB.next.Sub(now) != dpiFBRecheck {
		t.Errorf("after a fallen set's first success the next round is in %v, want %v", dpiFB.next.Sub(now), dpiFBRecheck)
	}
	if !dpiFallbackRecord("k", map[string]bool{"youtube": true, "discord": true}, true, now) || len(via()) != 0 {
		t.Fatalf("two successes did not bring youtube back: %v", via())
	}
	if dpiFB.next.Sub(now) != dpiFBEvery {
		t.Errorf("all well: next round in %v, want %v", dpiFB.next.Sub(now), dpiFBEvery)
	}
	// A round started before the strategy changed.
	dpiFallbackRecord("k", map[string]bool{"discord": false}, true, now)
	if dpiFallbackRecord("other", map[string]bool{"discord": false}, true, now) || len(via()) != 0 {
		t.Error("a round for an older run was counted")
	}
}

// The check addresses: a set's own, and the front pages of the first own
// sites.
func TestFallbackTargetsOwnSites(t *testing.T) {
	run := dpiRun{on: true, own: []string{"a.example", "b.example", "c.example", "d.example"},
		bySet: map[string][]string{dpiOwnSet: {"a.example"}}}
	got := dpiFallbackTargets(run)[dpiOwnSet]
	want := []string{"https://a.example/", "https://b.example/", "https://c.example/"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("own targets = %v, want %v", got, want)
	}
}

// A tick with a session up and the switch on finishes: it asks the session's
// state, which reads the bypass's routes, and that used to be asked with the
// fallback's own lock held — the loop waited on itself, and everything reading
// the routes waited with it.
func TestFallbackTickDoesNotWaitOnItself(t *testing.T) {
	withDPIRunning(t, []string{"youtube.com"})
	dpi.Lock()
	dpi.run.bySet = map[string][]string{"youtube": {"youtube.com"}}
	dpi.Unlock()
	withFallbackState(t, "", map[string]bool{"youtube": true})
	settingsMu.Lock()
	prev := appSettings
	appSettings.DPIFallback = true
	settingsMu.Unlock()
	t.Cleanup(func() { settingsMu.Lock(); appSettings = prev; settingsMu.Unlock() })
	cm := state.conn
	cm.mu.Lock()
	saved := cm.state
	cm.state = ConnState{Status: ConnConnected, Mode: ModeTUN}
	cm.mu.Unlock()
	t.Cleanup(func() { cm.mu.Lock(); cm.state = saved; cm.mu.Unlock() })
	round := dpiFallbackRound
	dpiFallbackRound = func(dpiRun) (map[string]bool, bool) { return map[string]bool{"youtube": true}, true }
	t.Cleanup(func() { dpiFallbackRound = round })

	done := make(chan struct{})
	go func() {
		now := time.Now()
		dpiFallbackTick(now)                     // a new run: starts over
		dpiFallbackTick(now.Add(dpiFBFirst * 2)) // due: a round
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("the fallback's tick never returned")
	}
	// And the routes can still be read while it runs.
	got := make(chan []string, 1)
	go func() { got <- dpiRoutedDomains() }()
	select {
	case <-got:
	case <-time.After(3 * time.Second):
		t.Fatal("the bypass's routes could not be read")
	}
}
