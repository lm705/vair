package winsys

import "testing"

func TestHiddenNameIsVairsShape(t *testing.T) {
	for name, want := range map[string]bool{
		"vair-1": true, "vair-12345": true, "vair-123456": false, "vair-": false,
		"Vair-12": false, "xc-tun-1": false, "vair-1 ": false, "Tailscale": false, "": false,
	} {
		if hiddenName.MatchString(name) != want {
			t.Errorf("%q: %v", name, !want)
		}
	}
}

func TestInUseAsksTheGuard(t *testing.T) {
	g := Guard{InUse: func(n string) bool { return n == "vair-7" }}
	if !inUse(g, "vair-7") || inUse(g, "vair-8") {
		t.Error("the guard's answer was not used")
	}
}
