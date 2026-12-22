package core

import (
	"net/netip"
	"net/url"
	"strings"
)

// probeTarget is what the routing and the DNS take through the tunnel for the
// check (tunnelCheckURL): its host name, or its address when it is one. Ahead
// of the user's lists and of everything that would send it around: the
// DPI-bypass sites, the without-VPN list, a bypass mode's direct default. Ahead
// of the block list too: a check that is blocked fails every server.
//
// "Not on any direct list" used to be all that kept the check in the tunnel, and
// the DPI lists broke that: www.gstatic.com is on the YouTube list, YouTube is
// on by default, and since 3.0.0 the bypass sites go around a full tunnel too.
// The check then measured the direct path — a dead server passed it, and where
// that path failed (a strategy that breaks the site, a DoH resolver the provider
// blocks) every server failed it, and AUTO went through the whole list. Neither
// for a loopback address, which never leaves the machine (a test's local
// server).
func probeTarget() (host string, ip netip.Addr) {
	u, err := url.Parse(tunnelCheckURL())
	if err != nil {
		return "", netip.Addr{}
	}
	h := strings.ToLower(u.Hostname())
	if a, err := netip.ParseAddr(h); err == nil {
		a = a.Unmap()
		if a.IsLoopback() || a.IsUnspecified() {
			return "", netip.Addr{}
		}
		return "", a
	}
	return h, netip.Addr{}
}

// autoProbeHost is probeTarget's name, "" for an address.
func autoProbeHost() string {
	h, _ := probeTarget()
	return h
}

// probeRouteRule is the sing-box route rule that keeps the tunnel check on the
// VPN (probeTarget), and probeDNSRule its name's lookup, through the tunnel's
// resolver; probeXrayRule is the same for xray. The exact name only: the rest
// of its domain stays wherever the lists put it. nil with nothing to route.
func probeRouteRule() map[string]interface{} {
	h, ip := probeTarget()
	switch {
	case h != "":
		return map[string]interface{}{"domain": []string{h}, "outbound": "proxy"}
	case ip.IsValid():
		return map[string]interface{}{"ip_cidr": []string{netip.PrefixFrom(ip, ip.BitLen()).String()}, "outbound": "proxy"}
	}
	return nil
}

func probeDNSRule(server string) map[string]interface{} {
	h := autoProbeHost()
	if h == "" || server == "" {
		return nil
	}
	return map[string]interface{}{"domain": []string{h}, "server": server}
}

func probeXrayRule() map[string]interface{} {
	h, ip := probeTarget()
	switch {
	case h != "":
		return map[string]interface{}{"type": "field", "domain": []string{"full:" + h}, "outboundTag": "proxy"}
	case ip.IsValid():
		return map[string]interface{}{"type": "field", "ip": []string{ip.String()}, "outboundTag": "proxy"}
	}
	return nil
}
