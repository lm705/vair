//go:build !windows

package report

// reportBrowserPolicies: the policies are read from the registry on Windows
// only.
func reportBrowserPolicies() []string { return nil }
