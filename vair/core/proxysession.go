package core

import (
	"fmt"
	"os"

	"vair/internal/enginecfg"

	"vair/internal/sysproxy"
)

// The system proxy as the settings and the connection want it; writing it is
// internal/sysproxy's.

// dpiProxySites is the DPI-bypass domains that go around the system proxy. In
// proxy mode the browser otherwise speaks only to the local proxy, where winws2
// never sees its packets; skipping the proxy for these names lets the browser
// connect itself, on the interface winws2 watches. Empty when the bypass is off.
//
// With the proxy kill-switch on, a connection the browser makes itself is
// blocked, so nothing is skipped: the names stay with the local proxy, whose
// engine sends them out directly (the bypass rule of enginecfg's xrayRouting and
// singboxRules) — its process is the one the block lets out, and the bypass
// engine sees those packets just the same. A name the skip list has no room for
// takes the same route, so nothing is lost by leaving it off.
func dpiProxySites() []string {
	if proxyKillSwitchEnabled() {
		return nil
	}
	var out []string
	for _, d := range effectiveDPIDomains() {
		// Only plain host names belong in a proxy skip list.
		if m, err := enginecfg.ParseRule(d); err == nil && m.Key == "domain_suffix" {
			out = append(out, m.Value)
		}
	}
	return out
}

// SystemProxyActive reports whether the OS proxy currently points at us. The UI
// reads it to label a live connection honestly: "system proxy" only when the
// system really was pointed here, and a plain local proxy when it wasn't —
// because the user turned it off, or because this desktop has no backend.
func SystemProxyActive() bool { return sysproxy.Port() > 0 }

// ReapplySystemProxy reconciles the OS proxy with the NoSystemProxy setting
// while a proxy-mode connection is live, so the toggle applies instantly:
// off→on unsets it, on→off points it back at the running listener.
func ReapplySystemProxy() {
	cs := state.conn.snap()
	if cs.Status != ConnConnected || cs.Mode != ModeProxy || cs.HTTPPort <= 0 {
		return
	}
	if noSystemProxyEnabled() {
		sysproxy.Unset()
	} else if err := sysproxy.Set(cs.HTTPPort, dpiProxySites()); err != nil {
		fmt.Fprintf(os.Stderr, "⚠  setSystemProxy: %v\n", err)
	}
}
