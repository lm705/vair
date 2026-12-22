package core

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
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

// bootstrapDoHURL is where a server's DoH endpoint is; a var only for tests.
var bootstrapDoHURL = func(server string) string {
	return "https://" + net.JoinHostPort(server, "443") + "/dns-query"
}

// bootstrapDoHClient is shared, without keep-alive (see ownHTTPClient), with
// HTTP/2 allowed — Quad9 refuses HTTP/1.1.
var bootstrapDoHClient = &http.Client{
	Timeout:   2500 * time.Millisecond,
	Transport: &http.Transport{ForceAttemptHTTP2: true, DisableKeepAlives: true, TLSHandshakeTimeout: 2 * time.Second},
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

// lookupBootstrap resolves host at the bootstrap server: over HTTPS, and in
// plain DNS only at a server that has never answered that way.
func lookupBootstrap(ctx context.Context, server, host string) ([]net.IP, error) {
	if speaksDoH(server) {
		ips, err := dohLookup(ctx, server, host)
		if err != nil && !errors.Is(err, netprobe.ErrNoSuchHost) && ctx.Err() == nil {
			ips, err = dohLookup(ctx, server, host) // a connection cut short gets one more try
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
		ips, err := dohLookup(tctx, server, host)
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
	return lookupIP(ctx, bootstrapResolver(server), host)
}

// lookupIP asks r for host's addresses: IPv4, and IPv6 for a name that has only
// that. IPv4 first, because it works on every network the program meets.
func lookupIP(ctx context.Context, r *net.Resolver, host string) ([]net.IP, error) {
	ips, err := r.LookupIP(ctx, "ip4", host)
	if netprobe.NoSuchHost(err) {
		if v6, err6 := r.LookupIP(ctx, "ip6", host); err6 == nil && len(v6) > 0 {
			return v6, nil
		}
	}
	return ips, err
}

// dohLookup is lookupIP over HTTPS.
func dohLookup(ctx context.Context, server, host string) ([]net.IP, error) {
	for _, typ := range []uint16{netprobe.TypeA, netprobe.TypeAAAA} {
		if ips, err := dohAsk(ctx, server, host, typ); err != nil || len(ips) > 0 {
			return ips, err
		}
	}
	return nil, netprobe.ErrNoSuchHost
}

// dohAsk asks server for host's records of one type with an RFC 8484 POST. No
// addresses and no error: the name exists and has none of that type.
func dohAsk(ctx context.Context, server, host string, typ uint16) ([]net.IP, error) {
	q, err := netprobe.Query(host, typ)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, bootstrapDoHURL(server), bytes.NewReader(q))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/dns-message")
	req.Header.Set("Accept", "application/dns-message")
	resp, err := bootstrapDoHClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if err != nil {
		return nil, err
	}
	return netprobe.Answers(body, typ)
}
