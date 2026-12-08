//go:build !windows

package core

// The proxy kill-switch is Windows-only (killswitch_other.go): nothing here
// holds the system resolver back from the proxy engine.
const proxyBlockStopsSystemDNS = false

func systemDNSAddrs() []string { return nil }
