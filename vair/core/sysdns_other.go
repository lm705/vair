//go:build !windows

package core

import (
	"os"
	"strings"
)

// The proxy kill-switch is Windows-only (killswitch_other.go): nothing here
// holds the system resolver back from the proxy engine.
const proxyBlockStopsSystemDNS = false

// systemDNSAddrs: nothing to read here. The proxy engine leaves the names to the
// system, and what a tunnel's engine asks over IPv6 the helper's guard refuses,
// at once.
var systemDNSAddrs = func() []string { return nil }

// searchDomains are the endings the system tries after a name it did not find.
func searchDomains() []string {
	var out []string
	for _, f := range []string{"/run/systemd/resolve/resolv.conf", "/etc/resolv.conf"} {
		data, _ := os.ReadFile(f)
		out = append(out, parseSearchDomains(string(data))...)
	}
	return out
}

// parseSearchDomains reads the "search" and "domain" lines of a resolv.conf.
func parseSearchDomains(conf string) []string {
	var out []string
	for _, line := range strings.Split(conf, "\n") {
		if f := strings.Fields(line); len(f) > 1 && (f[0] == "search" || f[0] == "domain") {
			out = append(out, f[1:]...)
		}
	}
	return out
}
