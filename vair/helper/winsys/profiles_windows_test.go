package winsys

import (
	"strings"
	"testing"
)

// What comes back from PowerShell is not always what PowerShell was asked for.
// A progress record — "Preparing modules for first use", rendered as CLIXML on
// the stream we read — was parsed as a firewall profile and written into the
// marker; the release then built a command around that name, the command
// failed, and a real profile was left blocking. A disconnect that leaves the
// firewall half shut is the worst kind of half: the machine looks online to
// whoever is on the other profile and is silent on this one.
func TestOnlyRealProfilesSurviveTheRead(t *testing.T) {
	for _, name := range []string{"Domain", "private", "PUBLIC"} {
		if !IsProfileName(name) {
			t.Errorf("%q is a firewall profile and was refused", name)
		}
	}
	for _, junk := range []string{"", "<Objs Version", "Preparing modules for first use.", "Name"} {
		if IsProfileName(junk) {
			t.Errorf("%q was taken for a firewall profile", junk)
		}
	}
	for _, action := range []string{"Allow", "block", "NotConfigured"} {
		if !IsOutboundAction(action) {
			t.Errorf("%q is an outbound action and was refused", action)
		}
	}
	for _, junk := range []string{"", `"1.1.0.1" xmlns="http://schemas.microsoft.com/powershell/2004/04"`, "Completed"} {
		if IsOutboundAction(junk) {
			t.Errorf("%q was taken for an outbound action", junk)
		}
	}
}

// "Not blocking" and "cannot tell" have to be different answers. The startup
// reconciliation throws away the only record of a standing block when the
// firewall says nothing is blocking — which is right after a Windows upgrade
// has reset it, and catastrophic if it were said because the firewall could
// not be read at all.
func TestTheFirewallReadSeparatesNoFromCannotTell(t *testing.T) {
	cases := []struct {
		name           string
		out            string
		blocking, know bool
	}{
		{"blocking", "ACTIVE:Public\nPROFILE:Domain=True/Allow\nPROFILE:Private=True/Allow\nPROFILE:Public=True/Block", true, true},
		{"open", "ACTIVE:Public\nPROFILE:Domain=True/Allow\nPROFILE:Private=True/Allow\nPROFILE:Public=True/NotConfigured", false, true},
		// Nothing readable: no profiles at all. The marker must survive this.
		{"unreadable", "", false, false},
	}
	for _, c := range cases {
		_, profiles := ParseFirewallState(c.out)
		blocking, known := false, len(profiles) > 0
		for _, p := range profiles {
			if strings.EqualFold(p.Outbound, "Block") {
				blocking = true
			}
		}
		if blocking != c.blocking || known != c.know {
			t.Errorf("%s: blocking=%v known=%v, want %v/%v", c.name, blocking, known, c.blocking, c.know)
		}
	}
}
