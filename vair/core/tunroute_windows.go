package core

import (
	"fmt"
	"net"
	"slices"

	"golang.org/x/sys/windows"

	"vair/internal/enginecfg"
)

// tunnelAddressThere reports whether an adapter, by whatever name, has the address
// the tunnel's is given. A variable for the tests.
var tunnelAddressThere = func() bool {
	all, err := net.InterfaceAddrs()
	return err != nil || slices.ContainsFunc(all, func(a net.Addr) bool {
		n, ok := a.(*net.IPNet)
		return ok && enginecfg.IsTunAddress(n.IP)
	})
}

// tunnelRouteOwner says whether the route Windows would pick for an ordinary
// address (tunRouteProbe) leads into iface, and which adapter it leads into
// otherwise. GetBestInterfaceEx only reads the routing table: no socket, no
// packet, nothing for a firewall to see.
func tunnelRouteOwner(iface string) (ours bool, owner string, err error) {
	tun, err := net.InterfaceByName(iface)
	if err != nil {
		if !tunnelAddressThere() {
			return false, "", errAdapterToCome
		}
		return false, "", fmt.Errorf("%w: %v", errNoAdapter, err)
	}
	var idx uint32
	if err := windows.GetBestInterfaceEx(&windows.SockaddrInet4{Addr: tunRouteProbe}, &idx); err != nil {
		return false, "", fmt.Errorf("route lookup: %w", err)
	}
	if int(idx) == tun.Index {
		return true, tun.Name, nil
	}
	if other, err := net.InterfaceByIndex(int(idx)); err == nil {
		return false, other.Name, nil
	}
	return false, fmt.Sprintf("interface #%d", idx), nil
}
