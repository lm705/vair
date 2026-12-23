package core

import (
	"strings"
	"time"
)

// Settings: AUTO's thresholds and ranking.

// The switch tolerance, with the defaults the numbers used to be hard-coded to.
func autoSwitchToleranceMs() int64 {
	settingsMu.RLock()
	defer settingsMu.RUnlock()
	if v := appSettings.AutoSwitchToleranceMs; v != nil && *v >= 0 {
		return int64(*v)
	}
	return 20
}

func autoSwitchSpeedFactor() float64 {
	settingsMu.RLock()
	defer settingsMu.RUnlock()
	if v := appSettings.AutoSwitchSpeedPct; v != nil && *v >= 0 {
		return 1 + float64(*v)/100
	}
	return 1.15
}

func autoMinDwell() time.Duration {
	settingsMu.RLock()
	defer settingsMu.RUnlock()
	if v := appSettings.AutoMinDwellSec; v != nil && *v >= 0 {
		return time.Duration(*v) * time.Second
	}
	return 60 * time.Second
}

// sanitizeAutoSettings keeps the AUTO numbers inside the ranges the panel
// shows. The panel's own limits were only on the arrows: a typed 1000 was saved
// as a 1000-second health check against a stated maximum of 600.
func sanitizeAutoSettings(s *AppSettings) {
	clamp := func(v, lo, hi int) int {
		if v < lo {
			return lo
		}
		if v > hi {
			return hi
		}
		return v
	}
	if s.AutoHealthSec != 0 {
		s.AutoHealthSec = clamp(s.AutoHealthSec, 5, 600)
	}
	if s.AutoFailThreshold != 0 {
		s.AutoFailThreshold = clamp(s.AutoFailThreshold, 1, 10)
	}
	s.AutoMaxLatencyMs = clamp(s.AutoMaxLatencyMs, 0, 10000)
	for _, p := range []struct {
		v      **int
		lo, hi int
	}{{&s.AutoSwitchToleranceMs, 0, 5000}, {&s.AutoSwitchSpeedPct, 0, 500}, {&s.AutoMinDwellSec, 0, 3600}} {
		if *p.v != nil {
			n := clamp(**p.v, p.lo, p.hi)
			*p.v = &n
		}
	}
}

// Ranking modes for AUTO. Strings rather than an enum: they go through JSON to
// the settings file and back, and a number there would be unreadable and
// unstable the first time the order changed.
const (
	rankByDelay        = "delay"
	rankBySpeedLast    = "speed"
	rankByPingHistory  = "history"
	rankBySpeedHistory = "speed_history"
)

// autoRankMode returns the ranking mode, deriving it from the pre-2.6 pair when
// it has not been set.
//
// Both switches on becomes "speed", because that is what the program actually
// did: speed decided and history only separated equal speeds. Migrating it to
// "history" would silently change which server AUTO picks for everyone who had
// both on, which is precisely the kind of surprise an update must not deliver.
func autoRankMode() string {
	settingsMu.RLock()
	m := strings.TrimSpace(appSettings.AutoRankMode)
	bySpeed, stable := appSettings.AutoRankBySpeed, appSettings.AutoRankStable
	settingsMu.RUnlock()
	switch m {
	case rankByDelay, rankBySpeedLast, rankByPingHistory, rankBySpeedHistory:
		return m
	}
	switch {
	case bySpeed:
		return rankBySpeedLast
	case stable:
		return rankByPingHistory
	}
	return rankByDelay
}

// rankModeUsesSpeed reports whether the active ranking mode needs a speed
// measurement — the answer to "should this background sweep run the speed test
// as well as the ping".
func rankModeUsesSpeed() bool {
	m := autoRankMode()
	return m == rankBySpeedLast || m == rankBySpeedHistory
}

// syncAutoRankLegacy keeps the two old booleans agreeing with the mode, so a
// downgrade to a build that only knows them lands on the nearest equivalent
// rather than on the default.
func syncAutoRankLegacy(s *AppSettings) {
	switch strings.TrimSpace(s.AutoRankMode) {
	case rankBySpeedLast, rankBySpeedHistory:
		s.AutoRankBySpeed, s.AutoRankStable = true, false
	case rankByPingHistory:
		s.AutoRankBySpeed, s.AutoRankStable = false, true
	case rankByDelay:
		s.AutoRankBySpeed, s.AutoRankStable = false, false
	}
}
