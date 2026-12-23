package core

import (
	"context"
	"errors"
	"fmt"
	"net"
	"sync"
	"time"
	"vair/internal/netprobe"
)

// The VPN server's name, asked for encrypted.
//
// The bootstrap lookup is the one name that has to be resolved before there is
// a tunnel, and it was asked over plain DNS on port 53: the provider's resolver
// was no longer the one answering, but anyone on the path — the provider's DPI
// first of all — still read which VPN server this machine was about to use. It
// is now asked over DNS over HTTPS (RFC 8484) at the bootstrap server's own
// address (Quad9 over HTTP/2 only).
//
// Plain DNS is left for one case: an address of the user's own that has never
// answered over HTTPS. A failure is no reason for it anywhere else, because
// anyone on the path can cause one: dropping a few packets to port 443 was all
// it took to have the name asked in the clear, for the rest of the run. So the
// servers known to speak it (dohServers) are never asked any other way, one
// that has answered once is remembered in the settings, and one that has not is
// tried again every dohRetryAfter.

// bootstrapDoHURL is where a server's DoH endpoint is, and bootstrapDoHClient
// what asks it; vars only for tests.
var (
	bootstrapDoHURL    = netprobe.DoHURL
	bootstrapDoHClient = netprobe.NewDoHClient()
)

// bootstrapWay is who asks the bootstrap server: this program, or the service
// for it (lookupsUnderBlock).
type bootstrapWay struct {
	https, plain func(ctx context.Context, server, host string) ([]net.IP, error)
}

var ownWay = bootstrapWay{
	https: func(ctx context.Context, server, host string) ([]net.IP, error) {
		return netprobe.LookupDoH(ctx, bootstrapDoHClient, bootstrapDoHURL(server), host)
	},
	plain: func(ctx context.Context, server, host string) ([]net.IP, error) {
		return netprobe.LookupIP(ctx, bootstrapResolver(server), host)
	},
}

// dohServers are the public resolvers known to answer DNS over HTTPS at their
// address: the ones the settings offer, and the second address of each.
var dohServers = map[string]bool{
	"9.9.9.9": true, "149.112.112.112": true, // Quad9
	"1.1.1.1": true, "1.0.0.1": true, // Cloudflare
	"8.8.8.8": true, "8.8.4.4": true, // Google
	"94.140.14.14": true, "94.140.15.15": true, // AdGuard
}

const (
	// dohRetryAfter is how long a server that did not answer over HTTPS is
	// asked in plain DNS before HTTPS is tried again.
	dohRetryAfter = 10 * time.Minute
	// dohFirstTry is the part of a lookup's time HTTPS gets at a server not
	// known to speak it, so that plain DNS has some left.
	dohFirstTry = 1500 * time.Millisecond
)

// dohState is when each server last failed to answer over HTTPS, for the
// servers plain DNS is allowed at.
var dohState = struct {
	sync.Mutex
	failed map[string]time.Time
}{failed: map[string]time.Time{}}

// speaksDoH reports whether server is known to answer over HTTPS.
func speaksDoH(server string) bool {
	settingsMu.RLock()
	defer settingsMu.RUnlock()
	return dohServers[server] || appSettings.BootstrapDoHSeen == server
}

// noteSpeaksDoH remembers that server answered over HTTPS, across restarts.
func noteSpeaksDoH(server string) {
	dohState.Lock()
	delete(dohState.failed, server)
	dohState.Unlock()
	if speaksDoH(server) {
		return
	}
	settingsMu.Lock()
	appSettings.BootstrapDoHSeen = server
	settingsMu.Unlock()
	saveSettings()
}

// lookup resolves host at the bootstrap server: over HTTPS, and in
// plain DNS only at a server that has never answered that way.
func (w bootstrapWay) lookup(ctx context.Context, server, host string) ([]net.IP, error) {
	if speaksDoH(server) {
		ips, err := w.https(ctx, server, host)
		if err != nil && !errors.Is(err, netprobe.ErrNoSuchHost) && ctx.Err() == nil {
			ips, err = w.https(ctx, server, host) // a connection cut short gets one more try
		}
		if err != nil && !errors.Is(err, netprobe.ErrNoSuchHost) {
			return nil, fmt.Errorf("DNS over HTTPS at %s: %w", server, err)
		}
		return ips, err
	}
	dohState.Lock()
	failed, tried := dohState.failed[server]
	dohState.Unlock()
	if !tried || time.Since(failed) > dohRetryAfter {
		tctx, cancel := context.WithTimeout(ctx, dohFirstTry)
		ips, err := w.https(tctx, server, host)
		cancel()
		if err == nil || errors.Is(err, netprobe.ErrNoSuchHost) {
			// "No such name" is an answer too, and it came over HTTPS.
			noteSpeaksDoH(server)
			return ips, err
		}
		dohState.Lock()
		dohState.failed[server] = time.Now()
		dohState.Unlock()
		vlog("warning", "bootstrap DNS %s does not answer DNS over HTTPS (%v) — the VPN server's name is asked for in plain DNS, which anyone on the path can read", server, err)
	}
	return w.plain(ctx, server, host)
}
