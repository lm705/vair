//go:build !windows

package dpi

import "vair/internal/tunclient"

// dialHelper connects to whoever runs the DPI engine: on Linux always the helper
// service, which is what runs nfqws2.
func dialHelper() (*tunclient.Client, error) { return tunclient.Dial() }
