package dpi

import "testing"

// A pass is scored against the baseline; the best brings back the most servers.
func TestVPNPickScoring(t *testing.T) {
	base := []int64{-1, 100, -1, -1}
	a := scoreVPNRow("a", []int64{90, 110, -1, -1}, base)
	b := scoreVPNRow("b", []int64{80, 120, 70, -1}, base)
	c := scoreVPNRow("c", []int64{-1, 100, -1, -1}, base)
	if a.Alive != 2 || a.Revived != 1 || b.Revived != 2 || c.Revived != 0 {
		t.Fatalf("scores %+v %+v %+v", a, b, c)
	}
	if got := bestVPNRow([]VPNPickRow{a, b, c}); got != "b" {
		t.Errorf("best %q, want b", got)
	}
	if got := bestVPNRow([]VPNPickRow{c}); got != "" {
		t.Errorf("a strategy that revived nothing was offered: %q", got)
	}
}
