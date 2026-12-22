//go:build windows

package core

import "net/netip"

// proxyBlockStopsSystemDNS: the proxy kill-switch's block lets the engines out
// but not the DNS Client service, which looks names up for every program here
// — xray's own lookups included (see enginecfg xraydns.go).
const proxyBlockStopsSystemDNS = true

// systemDNSAddrs are the resolvers the system itself asks: the DNS servers of
// the adapters that have a gateway (physicalSources), IPv4 first.
func systemDNSAddrs() []string {
	srcs, err := physicalSources()
	if err != nil {
		return nil
	}
	seen := map[netip.Addr]bool{}
	var v4, v6 []string
	for _, s := range srcs {
		for _, d := range s.dns {
			if seen[d] || !d.IsValid() || d.IsUnspecified() {
				continue
			}
			seen[d] = true
			if d.Is4() {
				v4 = append(v4, d.String())
			} else {
				v6 = append(v6, d.String())
			}
		}
	}
	return append(v4, v6...)
}
