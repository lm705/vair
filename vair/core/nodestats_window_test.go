package core

import "testing"

// The window is what the sparkline draws: newest last, failures marked, capped.
func TestRecentWindowKeepsTheLastMeasurements(t *testing.T) {
	nodeStats.Lock()
	nodeStats.m = map[int64]nodeStat{}
	nodeStats.dirty = map[int64]struct{}{}
	nodeStats.Unlock()

	// More checks than the window holds, with a failure early on so the mark for
	// one is in it, and a success last so the newest sample is a number. Both
	// facts are stated here rather than derived from the window size — the point
	// of the test is that the window follows the size, not that the arithmetic
	// happens to line up with it.
	const h = 4242
	const total = statsRecentMax + 5
	failAt := 2
	for i := 1; i <= total; i++ {
		recordPingStat(h, int64(i*10), i != failAt && i != total-1)
	}
	st := stabilityFor(h)
	if st == nil {
		t.Fatalf("no history for a config that was measured %d times", total)
	}
	if len(st.Recent) != statsRecentMax {
		t.Errorf("window holds %d, want %d", len(st.Recent), statsRecentMax)
	}
	last := st.Recent[len(st.Recent)-1]
	if last != int16(total*10) {
		t.Errorf("newest sample is %d, want the last measurement", last)
	}
	var failures int
	for _, v := range st.Recent {
		if v < 0 {
			failures++
		}
	}
	if failures == 0 {
		t.Error("a failed check left no mark in the window")
	}
	if st.Percent < 0 || st.Percent > 100 {
		t.Errorf("answered = %d%%", st.Percent)
	}
	// The text form is what goes to the database and comes back.
	if got := recentFromText(recentToText(st.Recent)); len(got) != len(st.Recent) || got[0] != st.Recent[0] {
		t.Errorf("the window did not survive the round trip: %v", got)
	}
}

// Each kept sample carries when it was taken, and the text form stores the
// first stamp plus the gaps after it — a bulk test writes twenty samples inside
// one minute, and those gaps are what keeps the column small.
func TestTheKeptSamplesCarryTheirTimes(t *testing.T) {
	nodeStats.Lock()
	nodeStats.m = map[int64]nodeStat{}
	nodeStats.dirty = map[int64]struct{}{}
	nodeStats.Unlock()

	const h = 5151
	recordPingStat(h, 100, true)
	recordSpeedStat(h, 12.34)
	recordSpeedStat(h, 8.5)

	st, ok := statsFor(h)
	if !ok {
		t.Fatal("nothing was recorded")
	}
	if len(st.RecentAt) != len(st.Recent) {
		t.Errorf("%d delay samples, %d times", len(st.Recent), len(st.RecentAt))
	}
	if len(st.SpeedRecent) != 2 || len(st.SpeedRecentAt) != 2 {
		t.Fatalf("speed window = %v / %v, want both measurements", st.SpeedRecent, st.SpeedRecentAt)
	}
	// Hundredths of MB/s, newest last.
	if st.SpeedRecent[0] != 1234 || st.SpeedRecent[1] != 850 {
		t.Errorf("speed window = %v, want 12.34 then 8.5", st.SpeedRecent)
	}
	if st.RecentAt[0] <= 0 {
		t.Error("a sample was stored without a time")
	}

	// The round trip through the text form keeps the times, gaps and all.
	times := []int32{29430000, 29430000, 29430005, 29431445}
	if got := timesFromText(timesToText(times)); len(got) != len(times) {
		t.Fatalf("round trip lost samples: %v", got)
	} else {
		for i := range times {
			if got[i] != times[i] {
				t.Errorf("time %d = %d, want %d", i, got[i], times[i])
			}
		}
	}
	// Two samples a minute apart cost one character for the gap.
	if txt := timesToText([]int32{29430000, 29430001}); txt != "29430000,1" {
		t.Errorf("text form = %q, want the first stamp and the gap", txt)
	}

	// A row from an older build has values and no times: they read as unknown,
	// right-aligned, rather than shifting every value onto the wrong clock.
	if got := alignTimes(nil, 3); len(got) != 3 || got[0] != 0 {
		t.Errorf("times for an old row = %v, want three unknowns", got)
	}
	if got := alignTimes([]int32{7, 8}, 3); got[0] != 0 || got[1] != 7 || got[2] != 8 {
		t.Errorf("short times = %v, want them aligned to the newest values", got)
	}
}
