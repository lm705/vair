//go:build windows

package core

import (
	"strings"
	"testing"

	"vair/helper/winsys"
)

// setLiveTUNIface / liveTUNIface are what the sweep reads. The empty value has
// to mean "nothing is live", not "protect an adapter called empty string".
func TestLiveAdapterNameRoundTrips(t *testing.T) {
	defer setLiveTUNIface("")
	setLiveTUNIface("vair-42")
	if liveTUNIface() != "vair-42" {
		t.Errorf("live iface = %q", liveTUNIface())
	}
	setLiveTUNIface("")
	if liveTUNIface() != "" {
		t.Errorf("cleared iface = %q", liveTUNIface())
	}
	if strings.Contains(winsys.ReapScript(liveTUNIface()), "Where-Object") {
		t.Error("a cleared name must not filter the sweep")
	}
}
