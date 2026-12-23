package core

import (
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"
	"vair/helper/api"
)

// withFallbackState sets the fallback's state for a test and restores it after.
func withFallbackState(t *testing.T, key string, via map[string]bool) {
	t.Helper()
	dpiFB.Lock()
	old := struct {
		via               map[string]bool
		fails, oks, falls map[string]int
		key, note         string
		next, check       time.Time
	}{dpiFB.via, dpiFB.fails, dpiFB.oks, dpiFB.falls, dpiFB.runKey, dpiFB.note, dpiFB.next, dpiFB.checked}
	dpiFB.via, dpiFB.fails, dpiFB.oks, dpiFB.falls = via, map[string]int{}, map[string]int{}, map[string]int{}
	dpiFB.runKey, dpiFB.note, dpiFB.busy = key, "", false
	dpiFB.Unlock()
	t.Cleanup(func() {
		dpiFB.Lock()
		dpiFB.via, dpiFB.fails, dpiFB.oks, dpiFB.falls = old.via, old.fails, old.oks, old.falls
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

// A strategy that works now and then: every further fall asks for more
// successes in a row, and a set that stays open starts clean again.
func TestASetThatKeepsFallingComesBackMoreSlowly(t *testing.T) {
	withFallbackState(t, "k", nil)
	now := time.Now()
	round := func(ok bool) bool { return dpiFallbackRecord("k", map[string]bool{"youtube": ok}, true, now) }
	successes := func() int {
		for n := 1; n < 100; n++ {
			if round(true) {
				return n
			}
			want := dpiFBEvery
			if n < dpiFBNeed {
				want = dpiFBRecheck
			}
			if got := dpiFB.next.Sub(now); got != want {
				t.Errorf("success %d of a fallen set: the next round is in %v, want %v", n, got, want)
			}
		}
		t.Fatal("the set never came back")
		return 0
	}
	fall := func() { round(false); round(false) }
	for i, want := range []int{2, 4, 8, 16, 16} {
		if fall(); !dpiFallbackVia()["youtube"] {
			t.Fatal("two failures did not move the set")
		}
		if got := successes(); got != want {
			t.Errorf("fall %d: back after %d successes, want %d", i+1, got, want)
		}
	}
	for i := 0; i < dpiFBForget; i++ {
		round(true)
	}
	fall()
	if got := successes(); got != 2 {
		t.Errorf("after a long time open: back after %d successes, want 2", got)
	}
}

// withFallbackSession is a session up, the bypass running for youtube and the
// fallback on; it returns what the bypass asked to reconnect for.
func withFallbackSession(t *testing.T) (reconnects func() []string) {
	t.Helper()
	withDPIHelper(t)
	withProxySettings(t, func(s *AppSettings) { s.DPIServices, s.DPIFallback = []string{"youtube"}, true })
	withFallbackState(t, "", nil)
	cm := state.conn
	cm.mu.Lock()
	saved := cm.state
	cm.state = ConnState{Status: ConnConnected, Mode: ModeProxy}
	cm.mu.Unlock()
	var mu sync.Mutex
	var why []string
	old := dpiReconnect
	dpiReconnect = func(w string) { mu.Lock(); why = append(why, w); mu.Unlock() }
	t.Cleanup(func() {
		dpiReconnect = old
		cm.mu.Lock()
		cm.state = saved
		cm.mu.Unlock()
	})
	if err := SetDPIEnabled(true); err != nil {
		t.Fatal(err)
	}
	return func() []string { mu.Lock(); defer mu.Unlock(); return append([]string(nil), why...) }
}

// The bypass's resolver blocked by the provider: no name resolves around the
// tunnel, no site of the bypass opens — and it used to pass for a network that
// is down as long as it lasted. The VPN tells the two apart.
func TestAnUnansweringResolverIsAFailureWhenTheVPNWorks(t *testing.T) {
	reconnects := withFallbackSession(t)
	round, carries := dpiFallbackRound, vpnCarries
	t.Cleanup(func() { dpiFallbackRound, vpnCarries = round, carries })
	dpiFallbackRound = func(dpiRun) (map[string]bool, bool) { return map[string]bool{"youtube": false}, false }

	now := time.Now()
	dpiFallbackTick(now) // a new run: starts over
	rounds := func(vpn bool) {
		for i := 0; i < dpiFBNeed; i++ {
			vpnCarries = func() bool { return vpn }
			dpiFB.Lock()
			dpiFB.checked = time.Time{}
			due := dpiFB.next
			dpiFB.Unlock()
			dpiFallbackTick(due)
			eventually(t, "the round is counted", func() bool {
				dpiFB.Lock()
				defer dpiFB.Unlock()
				return !dpiFB.checked.IsZero() && !dpiFB.busy
			})
		}
	}
	rounds(false)
	if via := dpiFallbackVia(); len(via) > 0 || len(reconnects()) > 0 {
		t.Fatalf("with no network at all a set was moved: %v", via)
	}
	rounds(true)
	if !dpiFallbackVia()["youtube"] || len(effectiveDPIDomains()) > 0 {
		t.Error("the set does not go through the VPN")
	}
	eventually(t, "the session is reconnected", func() bool { return len(reconnects()) == 1 })
}

// An engine that stopped by itself leaves its sites on a direct path nothing
// opens: with the fallback on, the session is rebuilt without them.
func TestAnEngineThatStoppedSendsItsSitesThroughTheVPN(t *testing.T) {
	reconnects := withFallbackSession(t)
	dpi.Lock()
	h := dpi.h
	dpi.Unlock()
	dpiEngineLost(h, "gone")
	eventually(t, "the session is reconnected", func() bool { return len(reconnects()) == 1 })

	// Not when its sites were in the VPN already, and not with the fallback off.
	for _, via := range []map[string]bool{{"youtube": true}, nil} {
		if err := SetDPIEnabled(true); err != nil {
			t.Fatal(err)
		}
		withFallbackState(t, "", via)
		if via == nil {
			withProxySettings(t, func(s *AppSettings) { s.DPIFallback = false })
		}
		dpi.Lock()
		h = dpi.h
		dpi.Unlock()
		dpiEngineLost(h, "gone")
	}
	time.Sleep(50 * time.Millisecond)
	if n := len(reconnects()); n != 1 {
		t.Errorf("%d reconnects, want none more", n)
	}
}

// Lists that could not be read are named in the panel: the bypass runs, and
// with a VPN up opens nothing of the chosen sets.
func TestListsThatCouldNotBeReadAreSaid(t *testing.T) {
	f := withDPIHelper(t)
	withProxySettings(t, func(s *AppSettings) { s.DPIServices = []string{"youtube"} })
	f.set(func() {
		f.refuse = func(r *api.Request) string {
			if r.Op == api.OpDPILists {
				return "no such file"
			}
			return ""
		}
	})
	if err := SetDPIEnabled(true); err != nil {
		t.Fatal(err)
	}
	if w := DPIStatus().Warn; !strings.Contains(w, "could not be read: no such file") {
		t.Errorf("warning %q", w)
	}
}
