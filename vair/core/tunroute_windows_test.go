package core

import (
	"errors"
	"net"
	"os/exec"
	"testing"
	"time"
)

// The route lookup only reads the routing table, so it can run on a real
// machine: of the adapters that are up, exactly the one the default route
// leads into says "ours", and every other one names that adapter.
func TestTunnelRouteOwnerAgreesWithTheRoutingTable(t *testing.T) {
	ifs, err := net.Interfaces()
	if err != nil {
		t.Fatal(err)
	}
	var owners []string
	best := ""
	for _, ifc := range ifs {
		if ifc.Flags&net.FlagUp == 0 || ifc.Flags&net.FlagLoopback != 0 {
			continue
		}
		ours, owner, err := tunnelRouteOwner(ifc.Name)
		if err != nil {
			t.Skipf("no route to look up here: %v", err)
		}
		if ours {
			owners = append(owners, ifc.Name)
		} else if best == "" {
			best = owner
		} else if owner != best {
			t.Errorf("%s: the route leads into %q, another adapter said %q", ifc.Name, owner, best)
		}
	}
	if len(owners) != 1 {
		t.Fatalf("adapters the route leads into: %v, want exactly one", owners)
	}
	if best != "" && best != owners[0] {
		t.Errorf("the others name %q, the lookup on it says %q", best, owners[0])
	}
}

func TestTunnelRouteOwnerOfAMissingAdapter(t *testing.T) {
	if _, _, err := tunnelRouteOwner("vair-no-such-adapter"); !errors.Is(err, errNoAdapter) {
		t.Errorf("an adapter that does not exist: err = %v, want errNoAdapter", err)
	}
}

// A name the lookup cannot find must not cost every connect the whole wait.
func TestWaitTunnelRoutesGivesUpOnAMissingAdapter(t *testing.T) {
	cm := &connManager{}
	cmd := &exec.Cmd{}
	cm.cmd = cmd
	cm.state = ConnState{Status: ConnConnected, Mode: ModeTUN, TUNIface: "vair-no-such-adapter", StartedAt: time.Now()}
	start := time.Now()
	if v, _ := waitTunnelRoutes(cm, cmd, "vair-no-such-adapter"); v != routeUnknown {
		t.Errorf("verdict = %d, want routeUnknown", v)
	}
	if took := time.Since(start); took > noAdapterGrace+2*time.Second {
		t.Errorf("waited %v for an adapter that is not there", took)
	}
}
