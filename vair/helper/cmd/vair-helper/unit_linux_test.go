package main

import (
	"os"
	"strings"
	"testing"
)

// The unit starts after the network. Ordering it before a network target as well
// makes a cycle, and systemd breaks one by not starting something in it: with
// Before=network-pre.target that was NetworkManager on some boots.
func TestTheUnitDoesNotOrderItselfInACycle(t *testing.T) {
	b, err := os.ReadFile("../../../build/linux/systemd/vair-helper.service")
	if err != nil {
		t.Fatal(err)
	}
	after := false
	for _, line := range strings.Split(string(b), "\n") {
		line = strings.TrimSpace(line)
		after = after || line == "After=network.target"
		if strings.HasPrefix(line, "Before=") {
			t.Errorf("the unit has %q", line)
		}
	}
	if !after {
		t.Error("the unit does not start after network.target, so it would not stop before it")
	}
}
