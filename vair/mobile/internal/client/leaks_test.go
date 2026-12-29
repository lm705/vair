package client

import (
	"strings"
	"testing"

	"vair/mobile/internal/leaks"
	"vair/mobile/internal/phone"
)

// What a search for leaks has found is of its connection and its network, and the
// report has no address of it. The search itself is looked at from outside
// (libvair/outside_linux_test.go).
func TestWhatTheSearchForLeaksHasFound(t *testing.T) {
	c, app := newClient(t)
	if err := c.CheckLeaks(false); err != errNoConnection {
		t.Errorf("without a connection: %v", err)
	}
	if name := c.wishNow().Name; !strings.HasSuffix(name, ".invalid") || c.wishNow().Name == name {
		t.Errorf("the name asked for: %q", name)
	}
	c.connected(t, true)
	found := []leaks.Finding{{What: leaks.Sites, Verdict: leaks.Held, Address: "203.0.113.5", Country: "NL"}, {What: leaks.Calls, Verdict: leaks.Unknown, Why: leaks.Silent}}
	c.mu.Lock()
	c.tally.leaks = &leaksView{At: 5, Found: found, network: c.phone.Network()}
	c.mu.Unlock()
	if v := c.shown(t); v.Leaks == nil || v.Leaks.At != 5 || len(v.Leaks.Found) != 2 || v.Leaks.Found[0] != found[0] {
		t.Errorf("%+v", v.Leaks)
	}
	if r := c.Report(); !strings.Contains(r, "leaks: sites held, calls unknown (silent)\n") || strings.Contains(r, "203.0.113.5") {
		t.Errorf("the report: %s", r)
	}
	c.NetworkChanged(phone.Network{ID: 2, Name: "wlan0", Index: 7})
	if v := c.shown(t); v.Leaks != nil {
		t.Errorf("on another network: %+v", v.Leaks)
	}
	c.Disconnect()
	c.NetworkChanged(phone.Network{ID: 1, Name: "wlan0", Index: 7})
	if v := c.shown(t); v.Leaks != nil {
		t.Errorf("without the connection: %+v", v.Leaks)
	}
	app.Mu.Lock()
	defer app.Mu.Unlock()
	if strings.Contains(strings.Join(app.Lines, "\n"), "203.0.113.5") {
		t.Error("an address in the log")
	}
}
