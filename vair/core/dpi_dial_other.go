//go:build !windows

package core

import "vair/internal/tunclient"

// dialDPI connects to whoever runs the DPI engine: on Linux always the helper
// service, which is what runs nfqws2.
func dialDPI() (*tunclient.Client, error) { return tunclient.Dial() }
