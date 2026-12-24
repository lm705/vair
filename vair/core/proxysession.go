package core

import (
	"vair/internal/dpi"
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
// takes the same route, so nothing is lost by leaving it off. One with a
// subdomain that goes through the VPN for now is left off for it: the skip list
// covers the subdomains too.
func dpiProxySites() []string {
	if proxyKillSwitchEnabled() {
		return nil
	}
	var out []string
	routed := dpi.RoutedSites()
	_, _, parents := enginecfg.SitesUnder(dpi.FallenSites(), routed)
	for _, d := range routed {
		if parents[d] {
			continue
		}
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
//
// The setting is the connect and disconnect paths' to write, one at a time: with
// one of them at work this waits for it, off the caller's thread.
func ReapplySystemProxy() {
	cm := state.conn
	if cm.actionMu.TryLock() {
		defer cm.actionMu.Unlock()
		reconcileSystemProxy()
		return
	}
	go func() {
		cm.actionMu.Lock()
		defer cm.actionMu.Unlock()
		reconcileSystemProxy()
	}()
}

func reconcileSystemProxy() {
	cs := state.conn.snap()
	if cs.Status != ConnConnected || cs.Mode != ModeProxy || cs.HTTPPort <= 0 {
		return
	}
	if noSystemProxyEnabled() {
		dropSystemProxy()
	} else {
		setSystemProxy(cs.HTTPPort)
	}
}

// dropSystemProxy puts the system proxy back as Vair found it.
func dropSystemProxy() {
	if err := sysproxy.Unset(); err != nil {
		vlog("error", "system proxy: the setting from before Vair could not be put back: %v", err)
	}
}
