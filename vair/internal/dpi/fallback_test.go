package dpi

import (
	"reflect"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"
	"vair/helper/api"
)

// withFallbackState sets the fallback's state for a test and restores it after.
func withFallbackState(t *testing.T, key string, via map[string]bool) {
	t.Helper()
	fb.Lock()
	old := struct {
		via               map[string]bool
		fails, oks, falls map[string]int
		key, note         string
		next, check       time.Time
	}{fb.via, fb.fails, fb.oks, fb.falls, fb.runKey, fb.note, fb.next, fb.checked}
	fb.via, fb.fails, fb.oks, fb.falls = via, map[string]int{}, map[string]int{}, map[string]int{}
	fb.runKey, fb.note, fb.busy = key, "", false
	fb.Unlock()
	t.Cleanup(func() {
		fb.Lock()
		fb.via, fb.fails, fb.oks, fb.falls = old.via, old.fails, old.oks, old.falls
		fb.runKey, fb.note, fb.next, fb.checked = old.key, old.note, old.next, old.check
		fb.busy = false
		fb.Unlock()
	})
}

// A set the fallback took out leaves the routes — its sites only: one a set
// still bypassed also names stays — and the session's signature changes, so a
// live connection knows its routes are stale.
func TestFallenSetLeavesTheRoutes(t *testing.T) {
	routed := []string{"mine.example", "discord.com", "discord.media", "youtube.com", "googlevideo.com", "shared.example"}
	withRunning(t, routed)
	bypass.Lock()
	bypass.run.bySet = map[string][]string{
		ownSet:    {"mine.example", "shared.example"},
		"discord": {"discord.com", "discord.media"},
		"youtube": {"youtube.com", "googlevideo.com", "shared.example"},
	}
	bypass.Unlock()

	withFallbackState(t, "k", nil)
	plain := RoutedSig()
	if got := RoutedSites(); !reflect.DeepEqual(got, routed) {
		t.Fatalf("no set fallen: routed = %v", got)
	}

	withFallbackState(t, "k", map[string]bool{"youtube": true})
	want := []string{"mine.example", "discord.com", "discord.media", "shared.example"}
	if got := RoutedSites(); !reflect.DeepEqual(got, want) {
		t.Errorf("youtube fallen: routed = %v, want %v", got, want)
	}
	if got := FallenSites(); !reflect.DeepEqual(got, []string{"youtube.com", "googlevideo.com"}) {
		t.Errorf("youtube fallen: through the VPN = %v", got)
	}
	if RoutedSig() == plain {
		t.Error("the signature does not change when a set falls back")
	}
	// Discord's voice servers go with its sites: the rule for its calls is there
	// only while discord.media is bypassed.
	withFallbackState(t, "k", map[string]bool{"discord": true})
	if slices.Contains(RoutedSites(), "discord.media") {
		t.Error("Discord fell back, its voice servers did not")
	}
}

// Two failures in a row send a set through the VPN, two successes bring it
// back; a round that reached no resolver counts for nothing; a round for a run
// that has changed since is dropped.
func TestFallbackCountsRounds(t *testing.T) {
	withFallbackState(t, "k", nil)
	now := time.Now()
	via := func() map[string]bool { return fallbackVia() }

	if fallbackRecord("k", map[string]bool{"youtube": false, "discord": true}, true, now) {
		t.Fatal("one failure moved a set")
	}
	if fb.next.Sub(now) != fbConfirm {
		t.Errorf("after a first failure the next round is in %v, want %v", fb.next.Sub(now), fbConfirm)
	}
	// The network around the tunnel is down: not a failure of the bypass.
	if fallbackRecord("k", map[string]bool{"youtube": false, "discord": false}, false, now) {
		t.Fatal("an unreachable round moved a set")
	}
	if fb.note != fbNoteNetwork {
		t.Errorf("note = %q", fb.note)
	}
	if !fallbackRecord("k", map[string]bool{"youtube": false, "discord": true}, true, now) || !via()["youtube"] || via()["discord"] {
		t.Fatalf("a second failure did not send youtube alone through the VPN: %v", via())
	}
	if fallbackRecord("k", map[string]bool{"youtube": true, "discord": true}, true, now) {
		t.Fatal("one success brought youtube back")
	}
	if fb.next.Sub(now) != fbRecheck {
		t.Errorf("after a fallen set's first success the next round is in %v, want %v", fb.next.Sub(now), fbRecheck)
	}
	if !fallbackRecord("k", map[string]bool{"youtube": true, "discord": true}, true, now) || len(via()) != 0 {
		t.Fatalf("two successes did not bring youtube back: %v", via())
	}
	if fb.next.Sub(now) != fbEvery {
		t.Errorf("all well: next round in %v, want %v", fb.next.Sub(now), fbEvery)
	}
	// A round started before the strategy changed.
	fallbackRecord("k", map[string]bool{"discord": false}, true, now)
	if fallbackRecord("other", map[string]bool{"discord": false}, true, now) || len(via()) != 0 {
		t.Error("a round for an older run was counted")
	}
}

// The check addresses: a set's own, and the front pages of the first own
// sites.
func TestFallbackTargetsOwnSites(t *testing.T) {
	run := engineRun{on: true, own: []string{"a.example", "b.example", "c.example", "d.example"},
		bySet: map[string][]string{ownSet: {"a.example"}}}
	got := fallbackTargets(run)[ownSet]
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
	withRunning(t, []string{"youtube.com"})
	bypass.Lock()
	bypass.run.bySet = map[string][]string{"youtube": {"youtube.com"}}
	bypass.Unlock()
	withFallbackState(t, "", map[string]bool{"youtube": true})
	withSettings(t, func(s *Settings) { s.Fallback = true })
	withSession(t, SessionState{Up: true, TUN: true})
	session := Session
	Session = func() SessionState { RoutedSig(); return session() } // as the program's does
	t.Cleanup(func() { Session = session })
	round := fallbackRound
	fallbackRound = func(engineRun) (map[string]bool, bool) { return map[string]bool{"youtube": true}, true }
	t.Cleanup(func() { fallbackRound = round })

	done := make(chan struct{})
	go func() {
		now := time.Now()
		fallbackTick(now)                  // a new run: starts over
		fallbackTick(now.Add(fbFirst * 2)) // due: a round
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("the fallback's tick never returned")
	}
	// And the routes can still be read while it runs.
	got := make(chan []string, 1)
	go func() { got <- RoutedSites() }()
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
	round := func(ok bool) bool { return fallbackRecord("k", map[string]bool{"youtube": ok}, true, now) }
	successes := func() int {
		for n := 1; n < 100; n++ {
			if round(true) {
				return n
			}
			want := fbEvery
			if n < fbNeed {
				want = fbRecheck
			}
			if got := fb.next.Sub(now); got != want {
				t.Errorf("success %d of a fallen set: the next round is in %v, want %v", n, got, want)
			}
		}
		t.Fatal("the set never came back")
		return 0
	}
	fall := func() { round(false); round(false) }
	for i, want := range []int{2, 4, 8, 16, 16} {
		if fall(); !fallbackVia()["youtube"] {
			t.Fatal("two failures did not move the set")
		}
		if got := successes(); got != want {
			t.Errorf("fall %d: back after %d successes, want %d", i+1, got, want)
		}
	}
	for i := 0; i < fbForget; i++ {
		round(true)
	}
	fall()
	if got := successes(); got != 2 {
		t.Errorf("after a long time open: back after %d successes, want 2", got)
	}
}

// withFallbackSession is a session up, the bypass running for youtube and the
// fallback on; it returns how many times the bypass asked for a reconnect.
func withFallbackSession(t *testing.T) (asked func() int) {
	t.Helper()
	withHelper(t)
	withSettings(t, func(s *Settings) { s.Services, s.Fallback = []string{"youtube"}, true })
	withFallbackState(t, "", nil)
	withSession(t, SessionState{Up: true})
	// Its own count: the word of a test before may still be on its way.
	var n atomic.Int32
	old := Reconnect
	Reconnect = func(string) { n.Add(1) }
	t.Cleanup(func() { Reconnect = old })
	if err := SetEnabled(true); err != nil {
		t.Fatal(err)
	}
	return func() int { return int(n.Load()) }
}

// The bypass's resolver blocked by the provider: no name resolves around the
// tunnel, no site of the bypass opens — and it used to pass for a network that
// is down as long as it lasted. The VPN tells the two apart.
func TestAnUnansweringResolverIsAFailureWhenTheVPNWorks(t *testing.T) {
	asked := withFallbackSession(t)
	round := fallbackRound
	t.Cleanup(func() { fallbackRound = round })
	carries := func(yes bool) { program.Lock(); program.carries = yes; program.Unlock() }
	t.Cleanup(func() { carries(false) })
	fallbackRound = func(engineRun) (map[string]bool, bool) { return map[string]bool{"youtube": false}, false }

	now := time.Now()
	fallbackTick(now) // a new run: starts over
	rounds := func(vpn bool) {
		carries(vpn)
		for i := 0; i < fbNeed; i++ {
			fb.Lock()
			fb.checked = time.Time{}
			due := fb.next
			fb.Unlock()
			fallbackTick(due)
			eventually(t, "the round is counted", func() bool {
				fb.Lock()
				defer fb.Unlock()
				return !fb.checked.IsZero() && !fb.busy
			})
		}
	}
	rounds(false)
	if via := fallbackVia(); len(via) > 0 || asked() > 0 {
		t.Fatalf("with no network at all a set was moved: %v", via)
	}
	rounds(true)
	if !fallbackVia()["youtube"] || len(RoutedSites()) > 0 {
		t.Error("the set does not go through the VPN")
	}
	eventually(t, "the session is reconnected", func() bool { return asked() == 1 })
}

// An engine that stopped by itself leaves its sites on a direct path nothing
// opens: with the fallback on, the session is rebuilt without them.
func TestAnEngineThatStoppedSendsItsSitesThroughTheVPN(t *testing.T) {
	asked := withFallbackSession(t)
	bypass.Lock()
	h := bypass.h
	bypass.Unlock()
	running := RoutedSig()
	engineLost(h, "gone")
	eventually(t, "the session is reconnected", func() bool { return asked() == 1 })
	if got := FallenSites(); len(got) == 0 || RoutedSites() != nil {
		t.Errorf("through the VPN %v, around it %v; want every site through it", got, RoutedSites())
	}
	stopped := RoutedSig()
	if stopped == "" || stopped == running {
		t.Error("the session cannot tell that its routes have changed")
	}
	if st := Status(); len(st.FallbackVia) == 0 || st.Running {
		t.Errorf("the panel names %v as going through the VPN", st.FallbackVia)
	}
	// The switch still decides, with a reconnect each way.
	fallbackSwitched(false)
	if FallenSites() != nil || RoutedSig() != "" {
		t.Error("the sites stay in the VPN with the fallback off")
	}
	fallbackSwitched(true)
	if RoutedSig() != stopped {
		t.Error("the fallback is on again, and the sites are not in the VPN")
	}
	eventually(t, "the session is reconnected twice more", func() bool { return asked() == 3 })

	// Not when its sites were in the VPN already, and not with the fallback off.
	for _, via := range []map[string]bool{{"youtube": true}, nil} {
		if err := SetEnabled(true); err != nil {
			t.Fatal(err)
		}
		withFallbackState(t, "", via)
		if via == nil {
			withSettings(t, func(s *Settings) { s.Fallback = false })
		}
		bypass.Lock()
		h = bypass.h
		bypass.Unlock()
		engineLost(h, "gone")
	}
	time.Sleep(50 * time.Millisecond)
	if n := asked(); n != 3 {
		t.Errorf("%d reconnects, want none more", n-3)
	}
	if FallenSites() != nil {
		t.Error("the sites of a stopped bypass go through the VPN with the fallback off")
	}

	// A check of strategies made meanwhile changes nothing for the session; on
	// again, the sites are the bypass's; turned off, it leaves nothing behind.
	withSettings(t, func(s *Settings) { s.Fallback = true })
	lose := func() {
		if err := SetEnabled(true); err != nil {
			t.Fatal(err)
		}
		if FallenSites() != nil {
			t.Error("the bypass runs, and its sites still go through the VPN")
		}
		bypass.Lock()
		h = bypass.h
		bypass.Unlock()
		engineLost(h, "gone")
	}
	lose()
	before := RoutedSig()
	giveBack := borrowEngine()
	if err := startWith("general"); err != nil {
		t.Fatal(err)
	}
	during := RoutedSig()
	giveBack()
	if before == "" || during != before || RoutedSig() != before {
		t.Errorf("the session's routes over a check: %q, %q, %q", before, during, RoutedSig())
	}
	lose()
	if err := SetEnabled(false); err != nil {
		t.Fatal(err)
	}
	if FallenSites() != nil {
		t.Error("turned off, the bypass still sends its sites through the VPN")
	}
}

// Lists that could not be read are named in the panel: the bypass runs, and
// with a VPN up opens nothing of the chosen sets.
func TestListsThatCouldNotBeReadAreSaid(t *testing.T) {
	f := withHelper(t)
	withSettings(t, func(s *Settings) { s.Services = []string{"youtube"} })
	f.set(func() {
		f.refuse = func(r *api.Request) string {
			if r.Op == api.OpDPILists {
				return "no such file"
			}
			return ""
		}
	})
	if err := SetEnabled(true); err != nil {
		t.Fatal(err)
	}
	if w := Status().Warn; !strings.Contains(w, "could not be read: no such file") {
		t.Errorf("warning %q", w)
	}
}
