package core

import "testing"

// The rule exists for the stacks that hand TCP back to the operating system,
// and only for them: with gvisor nothing on the machine listens, so there is
// nothing for the firewall to block and no reason to open a door.
func TestTheEngineDoorFollowsTheStack(t *testing.T) {
	settingsMu.Lock()
	saved := appSettings
	settingsMu.Unlock()
	t.Cleanup(func() { settingsMu.Lock(); appSettings = saved; settingsMu.Unlock() })

	for _, tc := range []struct {
		stack string
		want  bool
	}{
		{"", false}, // default is gvisor
		{"gvisor", false},
		{"mixed", true},
		{"system", true},
		{"nonsense", false}, // falls back to gvisor, so no door either
	} {
		settingsMu.Lock()
		appSettings.TUNStack = tc.stack
		settingsMu.Unlock()
		if got := engineNeedsFirewallRule(); got != tc.want {
			t.Errorf("stack %q: needs a firewall rule = %v, want %v", tc.stack, got, tc.want)
		}
	}
}
