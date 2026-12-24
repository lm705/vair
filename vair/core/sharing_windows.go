package core

import (
	"net"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
)

// uplinkForwards reports whether the network card this machine goes online by
// passes other devices' traffic on, for IPv4 or IPv6. known is false while the
// machine is offline. A variable for the tests.
var uplinkForwards = func() (forwards, known bool) {
	for _, family := range []uint16{windows.AF_INET, windows.AF_INET6} {
		if row, ok := uplink(family); ok {
			known = true
			forwards = forwards || row.ForwardingEnabled != 0
		}
	}
	return forwards, known
}

// uplink is the interface with the best default route that is not a tunnel of
// ours.
func uplink(family uint16) (best windows.MibIpInterfaceRow, ok bool) {
	var tab *windows.MibIpForwardTable2
	if windows.GetIpForwardTable2(family, &tab) != nil {
		return best, false
	}
	defer windows.FreeMibTable(unsafe.Pointer(tab))
	var metric uint32
	for _, r := range tab.Rows() {
		if r.DestinationPrefix.PrefixLength != 0 {
			continue
		}
		if i, err := net.InterfaceByIndex(int(r.InterfaceIndex)); err != nil || strings.HasPrefix(i.Name, "vair-") {
			continue
		}
		row := windows.MibIpInterfaceRow{Family: family, InterfaceLuid: r.InterfaceLuid}
		if windows.GetIpInterfaceEntry(&row) != nil || row.Connected == 0 {
			continue
		}
		if m := r.Metric + row.Metric; !ok || m < metric {
			best, metric, ok = row, m, true
		}
	}
	return best, ok
}
