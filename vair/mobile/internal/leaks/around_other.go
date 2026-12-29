//go:build !linux

package leaks

import (
	"context"
	"net/netip"
)

// leave is Linux's and Android's.
func leave(context.Context, string, netip.Addr) string { return Unknown }
