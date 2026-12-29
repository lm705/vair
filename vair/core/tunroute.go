package core

import (
	"context"
	"errors"
	"time"
)

// Waiting for the routes before the tunnel check.
//
// "Tunnel up" means the engine survived its first seconds and the adapter
// exists. It does not mean the system sends anything into it. On Windows
// sing-box adds its routes (and strict_route's filters) in a step that comes
// after the adapter, and on some machines that step takes longer than ten
// seconds — sing-box warns "starting tun interface take too much time to
// finish!". A check made in that gap tests the wrong thing: without a block it
// can pass over the ordinary connection, and with one it fails a tunnel that
// was about to work.
//
// So the check first waits until the route the system would pick for an
// ordinary address leads into the tunnel's adapter. Reading the routing table
// sends nothing anywhere. And when the time runs out with the route leading
// somewhere else — another VPN's adapter, which takes everything with routes
// more specific than ours — the session cannot carry anything whatever the
// server does, and the error says so instead of blaming the server.

// tunRouteWait is how long a new tunnel gets for its routes: past sing-box's
// own ten-second warning, with room to spare.
var tunRouteWait = 25 * time.Second

// tunRouteProbe is the address the routing table is asked about: one from a
// block reserved for documentation (RFC 5737), which no network routes on its
// own, so the answer is the default route's. Nothing is sent to it.
var tunRouteProbe = [4]byte{203, 0, 113, 1}

// errRouteNotMeasured is what platforms without the lookup answer.
var errRouteNotMeasured = errors.New("not measured on this platform")

// errNoAdapter: there is a tunnel's adapter, but not by that name. A few seconds of
// this mean the lookup cannot follow it, and the check goes on without the wait
// rather than spend the whole of it on every connect.
var errNoAdapter = errors.New("no adapter by that name")

// errAdapterToCome: there is none yet. Windows can take fifteen seconds to make one,
// and a check in that time would pass by the ordinary connection and call the
// session a working one.
var errAdapterToCome = errors.New("the adapter is not there yet")

const noAdapterGrace = 3 * time.Second

type routeVerdict int

const (
	routeUnknown   routeVerdict = iota // could not tell; check as before
	routeOurs                          // the system sends traffic into the tunnel
	routeElsewhere                     // it sends it through another adapter
)

// waitTunnelRoutes waits, up to tunRouteWait, until the system routes ordinary
// traffic into iface, and logs how long that took. other names the adapter
// that has the route instead (routeElsewhere).
func waitTunnelRoutes(ctx context.Context, cm *connManager, session uint64, iface string) (v routeVerdict, other string) {
	if iface == "" {
		return routeUnknown, ""
	}
	cm.mu.Lock()
	upAt := cm.state.StartedAt
	cm.mu.Unlock()
	start := time.Now()
	var lastErr error
	for {
		ours, owner, err := tunnelRouteOwner(iface)
		if errors.Is(err, errRouteNotMeasured) {
			return routeUnknown, ""
		}
		if err == nil && ours {
			if waited := time.Since(start); waited >= time.Second {
				vlog("info", "routes: the system sends traffic into %s %.1f s after the tunnel came up — the check waited %.1f s for them", iface, time.Since(upAt).Seconds(), waited.Seconds())
			} else {
				vlog("info", "routes: the system sends traffic into %s", iface)
			}
			return routeOurs, ""
		}
		other, lastErr = owner, err
		if errors.Is(err, errNoAdapter) && time.Since(start) >= noAdapterGrace {
			break
		}
		if time.Since(start) >= tunRouteWait || !sessionStillOurs(cm, session) || !pause(ctx, 250*time.Millisecond) {
			break
		}
	}
	if ctx.Err() != nil || !sessionStillOurs(cm, session) {
		return routeUnknown, ""
	}
	if lastErr != nil || other == "" {
		vlog("info", "routes: could not tell where the system sends traffic (%v) — checking the tunnel anyway", lastErr)
		return routeUnknown, ""
	}
	vlog("warning", "routes: %.0f s after the tunnel came up the system still sends traffic through %q, not %s — another VPN or a network program holds the routes", time.Since(upAt).Seconds(), other, iface)
	return routeElsewhere, other
}
