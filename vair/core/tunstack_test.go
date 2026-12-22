package core

import "testing"

// The stack is a word handed straight to the engine: an unrecognised one is a
// configuration it refuses to start on, so anything but the two alternatives
// falls back to the default rather than reaching it.
func TestTheTunnelStackFallsBackToTheDefault(t *testing.T) {
	settingsMu.Lock()
	saved := appSettings
	settingsMu.Unlock()
	t.Cleanup(func() { settingsMu.Lock(); appSettings = saved; settingsMu.Unlock() })

	for _, tc := range []struct{ set, want string }{
		{"", "gvisor"},
		{"gvisor", "gvisor"},
		{"mixed", "mixed"},
		{"system", "system"},
		{"GVISOR", "gvisor"},
		{"nonsense", "gvisor"},
	} {
		settingsMu.Lock()
		appSettings.TUNStack = tc.set
		settingsMu.Unlock()
		if got := tunStack(); got != tc.want {
			t.Errorf("stack %q → %q, want %q", tc.set, got, tc.want)
		}
	}
}
