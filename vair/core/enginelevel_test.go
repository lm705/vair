package core

import "testing"

// "Count rule matches" runs sing-box at debug because the rule-match line is
// printed at no lower level. That is a request for a counter, not for a wall of
// narration — and the narration used to arrive anyway, with "Verbose logs"
// switched off and looking broken.
func TestDebugNarrationNeedsVerboseLogs(t *testing.T) {
	settingsMu.Lock()
	saved := appSettings
	settingsMu.Unlock()
	t.Cleanup(func() { settingsMu.Lock(); appSettings = saved; settingsMu.Unlock() })

	dbg := []byte("+0700 2026-08-16 14:02:32 DEBUG [414 2ms] router: match[3] process_name=[xray.exe] => route(direct)")
	info := []byte("+0700 2026-08-16 14:02:32 INFO [414 0ms] inbound/tun[tun-in]: inbound connection to 198.18.0.32:443")
	err := []byte("+0700 2026-08-16 14:02:32 ERROR something broke")

	settingsMu.Lock()
	appSettings.VerboseLogs = false
	settingsMu.Unlock()
	if engineLineWanted("singbox", dbg) {
		t.Error("a debug line reaches the panel with verbose logs off")
	}
	for _, keep := range [][]byte{info, err} {
		if !engineLineWanted("singbox", keep) {
			t.Errorf("dropped a line that is not debug: %s", keep)
		}
	}
	// xray has no debug level and its access lines must survive whatever the
	// word "DEBUG" happens to appear inside.
	if !engineLineWanted("xray", dbg) {
		t.Error("xray output is being filtered by sing-box's level word")
	}

	settingsMu.Lock()
	appSettings.VerboseLogs = true
	settingsMu.Unlock()
	if !engineLineWanted("singbox", dbg) {
		t.Error("verbose logs is on and the debug line is still dropped")
	}
}
