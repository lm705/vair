package main

import (
	"testing"
	"time"

	"vair/helper/api"
)

// What only reads, and the ping a tunnel lives by, never waits for a start.
func TestReadsAndPingsWaitForNobody(t *testing.T) {
	var ts turns
	for _, op := range []api.Op{api.OpHello, api.OpPing, api.OpStatus, api.OpBlockStatus, api.OpPutRuleSet,
		api.OpDPIStatus, api.OpDPIManifest, api.OpDPILists, api.OpDiagnostics} {
		if ts.of(op) != nil {
			t.Errorf("%s waits for its turn", op)
		}
	}
	for _, op := range []api.Op{api.OpStartTUN, api.OpStop, api.OpKillSwitch, api.OpSessionBlock, api.OpPersistentBlock} {
		if ts.of(op) != &ts.tunnel {
			t.Errorf("%s does not take the tunnel's turn", op)
		}
	}
	for _, op := range []api.Op{api.OpPutDPIBundle, api.OpDPIStart, api.OpDPIStop, api.OpDPIVPNTargets} {
		if ts.of(op) != &ts.dpi {
			t.Errorf("%s does not take the DPI engine's turn", op)
		}
	}
	if ts.of(api.OpFirewall) != &ts.firewall {
		t.Error("the firewall rules are changed out of turn")
	}
}

// The teardown at the end waits for a request under way, but not for ever, and
// nothing is started after it.
func TestTheTurnsCloseForGood(t *testing.T) {
	var ts turns
	ts.tunnel.Lock()
	start := time.Now()
	time.AfterFunc(100*time.Millisecond, ts.tunnel.Unlock)
	ts.close(5 * time.Second)
	if d := time.Since(start); d < 100*time.Millisecond || d > 2*time.Second {
		t.Errorf("closed after %v, want just after the request under way", d)
	}
	if ts.tunnel.TryLock() || ts.dpi.TryLock() {
		t.Error("a request can still start something")
	}

	var stuck turns
	stuck.tunnel.Lock()
	start = time.Now()
	stuck.close(100 * time.Millisecond)
	if d := time.Since(start); d > 2*time.Second {
		t.Errorf("waited %v for a request that does not end", d)
	}
}
