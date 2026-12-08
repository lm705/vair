//go:build !windows

package core

// dialDPI connects to whoever runs the DPI engine: on Linux always the helper
// service, which is what runs nfqws2.
func dialDPI() (*helperClient, error) { return dialHelper() }
