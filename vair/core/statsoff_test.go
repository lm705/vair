package core

import "testing"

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
}
