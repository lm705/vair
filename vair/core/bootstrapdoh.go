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
// address, which every preset answers on (Quad9 over HTTP/2 only). A server
// that does not — a custom address — is asked in plain DNS as before, and the
// log says so once; one that did answer is not dropped to plain DNS for a
// single failure, which an attacker on the path could cause on purpose.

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

// dohState remembers, per server, whether it has answered over DoH: one that
// never has is treated as a plain-DNS server after the first failure (no point
// waiting on it at every lookup), one that has is never quietly downgraded.
var dohState = struct {
	sync.Mutex
	works map[string]bool // true: answered; false: tried and does not
}{works: map[string]bool{}}

// lookupBootstrap resolves host at the bootstrap server: DoH, and plain DNS
// only for a server that has never answered DoH.
func lookupBootstrap(ctx context.Context, server, host string) ([]net.IP, error) {
	dohState.Lock()
	works, known := dohState.works[server]
	dohState.Unlock()
	if !known || works {
		ips, err := dohLookupA(ctx, server, host)
		if err == nil || errors.Is(err, netprobe.ErrNoSuchHost) {
			// "No such name" is an answer too, and it came over DoH: the
			// server speaks it, and nothing more is asked anywhere else.
			dohState.Lock()
			dohState.works[server] = true
			dohState.Unlock()
			return ips, err
		}
		if works {
			// It has answered before: a failure now is not a reason to hand
			// the name to anyone listening on the path.
			return nil, fmt.Errorf("DNS over HTTPS at %s: %w", server, err)
		}
		dohState.Lock()
		dohState.works[server] = false
		dohState.Unlock()
		vlog("warning", "bootstrap DNS %s does not answer DNS over HTTPS (%v) — the VPN server's name is asked for in plain DNS, which anyone on the path can read", server, err)
	}
	return bootstrapResolver(server).LookupIP(ctx, "ip4", host)
}

// dohLookupA asks server for host's IPv4 addresses with an RFC 8484 POST.
func dohLookupA(ctx context.Context, server, host string) ([]net.IP, error) {
	q, err := netprobe.QueryA(host)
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
	return netprobe.AnswersA(body)
}
