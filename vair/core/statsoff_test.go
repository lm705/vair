package core

import (
	"sync"
	"testing"
	"time"
)

// Statistics switched off record nothing: not while they are off, and not
// later either — turning them back on used to fold the whole off period into
// the lifetime total at the next save.
func TestTrafficWhileStatisticsAreOffIsNeverCounted(t *testing.T) {
	settingsMu.Lock()
	prev := appSettings
	appSettings.StatsTotalUp, appSettings.StatsTotalDown = 0, 0
	settingsMu.Unlock()
	defer func() {
		settingsMu.Lock()
		appSettings = prev
		settingsMu.Unlock()
	}()
	total := func() int64 {
		settingsMu.RLock()
		defer settingsMu.RUnlock()
		return appSettings.StatsTotalDown
	}

	c := &trafficCounter{}
	wasOn, ticks := true, 0

	// On: 1000 bytes, not yet folded in (the fold is every 30 ticks).
	c.Down.Add(1000)
	statsTick(c, true, &wasOn, &ticks)
	// Off: the 1000 seen while on are kept at once; the 5000 after are not.
	statsTick(c, false, &wasOn, &ticks)
	if got := total(); got != 1000 {
		t.Fatalf("switching off: total %d, want the 1000 seen while on", got)
	}
	c.Down.Add(5000)
	statsTick(c, false, &wasOn, &ticks)
	// On again, and on for a full fold interval.
	for i := 0; i < 30; i++ {
		statsTick(c, true, &wasOn, &ticks)
	}
	if got := total(); got != 1000 {
		t.Errorf("after switching back on: total %d, want 1000 — the off period came back in", got)
	}
	c.Down.Add(200)
	for i := 0; i < 30; i++ {
		statsTick(c, true, &wasOn, &ticks)
	}
	if got := total(); got != 1200 {
		t.Errorf("traffic after switching back on: total %d, want 1200", got)
	}
	// The session counter the window shows leaves the off period out too.
	if got := statsSnapshot(c)["session_down"].(int64); got != 1200 {
		t.Errorf("session counter %d, want 1200", got)
	}
	// The raw counter stays whole for the liveness checks.
	if c.Down.Load() != 6200 {
		t.Errorf("raw counter %d, want 6200", c.Down.Load())
	}

	// Off again, and the session ends before the next tick: its record in the
	// session log leaves the last second out as well.
	settingsMu.Lock()
	appSettings.StatsDisabled = true
	settingsMu.Unlock()
	c.Down.Add(300)
	noteSessionEnded(ConnState{StartedAt: time.Now(), EntryName: "stats-off"}, c)
	sessions.Lock()
	last := sessions.rows[len(sessions.rows)-1]
	sessions.rows = sessions.rows[:len(sessions.rows)-1]
	sessions.Unlock()
	if last.Down != 1200 {
		t.Errorf("the session log says %d, want 1200", last.Down)
	}
}

// The ticker and the end of the session fold the same traffic in at the same
// moment: it is counted once.
func TestTrafficIsCountedOnce(t *testing.T) {
	isolateSettings(t)
	settingsMu.Lock()
	appSettings.StatsTotalDown = 0
	settingsMu.Unlock()
	c := &trafficCounter{}
	for range 50 {
		c.Down.Add(1000)
		var wg sync.WaitGroup
		for range 4 {
			wg.Go(func() { persistCounterDelta(c) })
		}
		wg.Wait()
	}
	if got := GetSettings().StatsTotalDown; got != 50000 {
		t.Errorf("total %d, want 50000", got)
	}
}
