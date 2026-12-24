//go:build !windows

package killswitch

// The firewall block is Windows-only for now, so there is nothing to read back.
func Gap() string { return "" }
