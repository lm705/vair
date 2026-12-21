//go:build !windows

package core

// tunnelRouteOwner is Windows-only. On Linux the routes go in with the
// interface (policy routing set up by the engine), and the lookup would have to
// follow the rules sing-box adds rather than one table; the check runs as it
// did.
func tunnelRouteOwner(string) (bool, string, error) { return false, "", errRouteNotMeasured }
