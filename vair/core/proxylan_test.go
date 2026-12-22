package core

import "testing"

// The inbound firewall rule follows the address the proxy listens on, in
// either mode: proxy mode with LAN access needs it as much as TUN sharing.
func TestTheProxyFirewallRuleFollowsTheListenAddress(t *testing.T) {
	settingsMu.Lock()
	prev := appSettings
	settingsMu.Unlock()
	defer func() {
		settingsMu.Lock()
		appSettings = prev
		settingsMu.Unlock()
	}()
	for _, c := range []struct {
		bind string
		lan  bool // the legacy toggle
		want bool
	}{
		{"", false, false},
		{"127.0.0.1", false, false},
		{"0.0.0.0", false, true},
		{"192.168.0.10", false, true},
		{"", true, true},            // an old settings file's "allow LAN"
		{"not-an-ip", false, false}, // falls back to localhost, as the listener does
	} {
		settingsMu.Lock()
		appSettings.ProxyBind, appSettings.ProxyAllowLAN = c.bind, c.lan
		appSettings.TunShareProxy = false
		settingsMu.Unlock()
		if got := ProxyOpenToLAN(); got != c.want {
			t.Errorf("bind %q (allow LAN %v): open to LAN = %v, want %v", c.bind, c.lan, got, c.want)
		}
	}
}
