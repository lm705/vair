package wfp

import (
	"testing"
)

// The inventory as this machine has it. Reading the filtering platform needs
// an elevated administrator; without one the call is refused and the test
// says so instead of failing.
func TestInventoryRuns(t *testing.T) {
	inv, err := Inventory()
	if err != nil {
		t.Skipf("not readable here: %v", err)
	}
	if len(inv.Sublayers) == 0 {
		t.Fatal("no sublayer with filters: Windows always has some")
	}
	for _, p := range inv.Providers {
		t.Logf("provider %-50q service %-16q filters %d", p.Name, p.Service, p.Filters)
	}
	for _, s := range inv.Sublayers {
		t.Logf("sublayer %-50q %-30q w=%#04x filters=%d out=%d in=%d redir=%d callouts=%d", s.Name, s.Provider, s.Weight, s.Filters, s.BlocksOut, s.BlocksIn, s.Redirects, s.Callouts)
	}
	for _, c := range inv.Callouts {
		t.Logf("callouts %-40q %d %q", c.Provider, c.Count, c.Names)
	}
}
