package osutil

import (
	"net"
	"net/netip"
	"slices"
)

// UDPHolder is a socket that has a UDP port.
type UDPHolder struct {
	Local netip.AddrPort
	ID    uint64 // Windows: when it was made. Linux: its inode
	PID   uint32 // Windows
}

// Same reports whether it is the same socket: a port that has been closed and opened
// again has another. Windows cannot tell two of one process made within a tick of its
// clock, up to 16 ms: those are the same program's at least. The address is no part of
// it, a socket that connects changes it.
func (h UDPHolder) Same(o UDPHolder) bool { return h.ID == o.ID && h.PID == o.PID }

// SendsFrom reports whether a datagram from this address may be the socket's.
func (h UDPHolder) SendsFrom(a netip.AddrPort) bool {
	l := h.Local.Addr()
	return h.Local.Port() == a.Port() && (l == a.Addr() || l.IsUnspecified())
}

// HoldersOf are those of all that may have sent a datagram from an address. A socket
// for both families has the port in both, but not every system lists it twice.
func HoldersOf(all []UDPHolder, from netip.AddrPort) (out []UDPHolder) {
	for _, v6 := range []bool{from.Addr().Is6(), true} {
		for _, h := range all {
			if h.Local.Addr().Is6() == v6 && h.SendsFrom(from) {
				out = append(out, h)
			}
		}
		if out != nil {
			break
		}
	}
	return out
}

// IsLocal reports whether an address is one of this computer's; without an answer
// from the system it is.
func IsLocal(a netip.Addr) bool {
	all, err := net.InterfaceAddrs()
	return err != nil || len(all) == 0 || slices.ContainsFunc(all, func(l net.Addr) bool {
		n, ok := l.(*net.IPNet)
		return ok && n.IP.Equal(a.AsSlice())
	})
}
