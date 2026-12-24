//go:build !windows

package selfupdate

// ReplaceAndRelaunch is Windows-only for now.
func ReplaceAndRelaunch(_ string, _ func()) error { return nil }

// CleanupLeftovers is Windows-only for now.
func CleanupLeftovers() {}
