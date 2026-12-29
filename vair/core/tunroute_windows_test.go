package core

import (
	"context"
	"errors"
	"net"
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

func withTunnelAddress(t *testing.T, there bool) {
	had := tunnelAddressThere
	t.Cleanup(func() { tunnelAddressThere = had })
	tunnelAddressThere = func() bool { return there }
}

func TestTunnelRouteOwnerOfAMissingAdapter(t *testing.T) {
	for there, want := range map[bool]error{true: errNoAdapter, false: errAdapterToCome} {
		withTunnelAddress(t, there)
		if _, _, err := tunnelRouteOwner("vair-no-such-adapter"); !errors.Is(err, want) {
			t.Errorf("an adapter with the address there: %v: err = %v, want %v", there, err, want)
		}
	}
}

// A name the lookup cannot find must not cost every connect the whole wait; an adapter
// that is yet to come does.
func TestWaitTunnelRoutesForAMissingAdapter(t *testing.T) {
	had := tunRouteWait
	t.Cleanup(func() { tunRouteWait = had })
	tunRouteWait = noAdapterGrace + 3*time.Second
	for there, want := range map[bool]time.Duration{true: noAdapterGrace, false: tunRouteWait} {
		withTunnelAddress(t, there)
		cm := &connManager{}
		cm.state = ConnState{Session: 1, Status: ConnConnected, Mode: ModeTUN, TUNIface: "vair-no-such-adapter", StartedAt: time.Now()}
		start := time.Now()
		if v, _ := waitTunnelRoutes(context.Background(), cm, 1, "vair-no-such-adapter"); v != routeUnknown {
			t.Errorf("verdict = %d, want routeUnknown", v)
		}
		if took := time.Since(start); took < want || took > want+2*time.Second {
			t.Errorf("with the address there: %v: waited %v, want %v", there, took, want)
		}
	}
}
