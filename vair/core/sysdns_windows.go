//go:build windows

package core

import (
	"net/netip"
	"strings"
	"vair/internal/leakcheck"

	"golang.org/x/sys/windows/registry"
)

// proxyBlockStopsSystemDNS: the proxy kill-switch's block lets the engines out
// but not the DNS Client service, which looks names up for every program here
// — xray's own lookups included (see enginecfg xraydns.go).
const proxyBlockStopsSystemDNS = true

// systemDNSAddrs are the resolvers the system itself asks: the DNS servers of
// the adapters that have a gateway (leakcheck.PhysicalSources), IPv4 first. A
// variable for the tests.
var systemDNSAddrs = func() []string {
	srcs, err := leakcheck.PhysicalSources()
	if err != nil {
		return nil
	}
	seen := map[netip.Addr]bool{}
	var v4, v6 []string
	for _, s := range srcs {
		for _, d := range s.DNS {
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

// searchDomains are the endings the system tries after a name it did not find:
// each network's own, the list set for the whole computer, and its domain.
func searchDomains() []string {
	var out []string
	srcs, _ := leakcheck.PhysicalSources()
	for _, s := range srcs {
		out = append(out, s.Search...)
	}
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, `SYSTEM\CurrentControlSet\Services\Tcpip\Parameters`, registry.QUERY_VALUE)
	if err != nil {
		return out
	}
	defer k.Close()
	for _, name := range []string{"SearchList", "Domain"} {
		if v, _, err := k.GetStringValue(name); err == nil {
			out = append(out, strings.FieldsFunc(v, func(r rune) bool { return r == ',' || r == ' ' })...)
		}
	}
	return out
}
