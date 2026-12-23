package remote

import (
	"net"
	"net/netip"
	"strings"
	"sync"
	"time"

	"vair/core"
)

// The web interface is for the devices around the computer. It listens on every
// address of it, though, and one of those can be reachable from the internet
// (PPPoE, a modem, a rented server), with no firewall rule in front on Linux
// and beside a portable copy. So a connection is looked at before anything of
// it is read.

// nearListener passes on the connections that come from this computer and from
// the networks it is on, and closes the others.
type nearListener struct {
	net.Listener
	told sync.Once
}

func (l *nearListener) Accept() (net.Conn, error) {
	for {
		c, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		from, err := netip.ParseAddrPort(c.RemoteAddr().String())
		if err == nil && isNear(from.Addr().Unmap(), ownNets()) {
			return c, nil
		}
		_ = c.Close()
		l.told.Do(func() {
			core.LogEvent("warn", "web interface: refused a device that is not on this computer's local networks (said once)")
		})
	}
}

// ownNet is an address of this computer with the network it is on.
type ownNet struct {
	ifc    string
	prefix netip.Prefix // the address itself, not masked
}

var ownNetsCache struct {
	sync.Mutex
	at   time.Time
	nets []ownNet
}

// ownNets lists this computer's networks, Vair's own tunnel left out. Read
// again after a few seconds: networks change while the server runs.
func ownNets() []ownNet {
	c := &ownNetsCache
	c.Lock()
	defer c.Unlock()
	if time.Since(c.at) < 5*time.Second {
		return c.nets
	}
	ifcs, err := net.Interfaces()
	if err != nil {
		return c.nets
	}
	c.at, c.nets = time.Now(), nil
	for _, ifc := range ifcs {
		if ifc.Flags&net.FlagUp == 0 || isOwnTunnel(ifc.Name) {
			continue
		}
		addrs, _ := ifc.Addrs()
		for _, a := range addrs {
			if p, err := netip.ParsePrefix(a.String()); err == nil && p.Addr().Is4() {
				c.nets = append(c.nets, ownNet{ifc: ifc.Name, prefix: p})
			}
		}
	}
	return c.nets
}

var (
	cgnat = netip.MustParsePrefix("100.64.0.0/10")
	// localRanges are the ranges a local network can have. Hamachi and Radmin
	// VPN use public ones nobody else is given on the internet.
	localRanges = []netip.Prefix{
		netip.MustParsePrefix("10.0.0.0/8"),
		netip.MustParsePrefix("172.16.0.0/12"),
		netip.MustParsePrefix("192.168.0.0/16"),
		netip.MustParsePrefix("169.254.0.0/16"),
		cgnat,
		netip.MustParsePrefix("25.0.0.0/8"),
		netip.MustParsePrefix("26.0.0.0/8"),
	}
)

// isNear reports whether from is this computer or a device on one of its local
// networks.
func isNear(from netip.Addr, own []ownNet) bool {
	if from.IsLoopback() {
		return true
	}
	local := false
	for _, r := range localRanges {
		local = local || r.Contains(from)
	}
	for _, n := range own {
		switch {
		case n.prefix.Addr() == from:
			return true
		case local && n.prefix.Contains(from):
			return true
		case cgnat.Contains(from) && strings.HasPrefix(strings.ToLower(n.ifc), "tailscale"):
			// Tailscale gives the computer an address without a network.
			return true
		}
	}
	return false
}
