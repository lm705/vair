package core

import (
	"context"
	"fmt"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"vair/internal/link"
)

// Resolving a server's name before the engine starts.

// preResolveVPNHost replaces p.Host (a domain) with a resolved IPv4
// address using Go's default resolver. The original hostname is moved
// to p.SNI so TLS still uses the right server name in its handshake
// — without this, certificate validation against an IP would fail.
//
// Why we do this even when DNS leak protection is off:
//   - Eliminates one DNS lookup that would happen inside xray, which
//     is harder to control or surface errors from.
//   - Makes the kill-switch / strict_route case actually startable —
//     when strict_route is on, sing-box's WFP filter would block
//     xray's UDP/53 probe to the OS resolver.
//   - No behaviour change for IP-only servers — pre-resolve is a
//     no-op.
//   - No behaviour change for TLS — SNI keeps the original domain.
//
// Static hosts take precedence over DNS. They're checked first so the
// user can pin a VPN server IP even when DNS resolution is broken.
//
// preResolveHost dispatches by Node.Kind to mutate the right discriminated
// union's Host/SNI fields. Each protocol's params carry their own copies,
// so the dispatcher writes through whichever pointer the parser populated.
func preResolveHost(n *link.Node) error {
	if n == nil {
		return nil
	}
	// A TLS link without sni= presents the Host header's name, as v2rayN does
	// (StreamParams.TLSServerName) — before the server's address can be put
	// there below, which would otherwise win.
	if sp := n.Stream(); sp != nil && sp.Security == "tls" && sp.SNI == "" {
		sp.SNI = sp.TLSServerName()
	}
	switch n.Kind {
	case link.KindVLESS:
		if n.Vless == nil {
			return nil
		}
		if err := resolveHostIntoSNI(&n.Vless.Host, &n.Vless.SNI); err != nil {
			return err
		}
		n.Host = n.Vless.Host
	case link.KindTrojan:
		if n.Trojan == nil {
			return nil
		}
		if err := resolveHostIntoSNI(&n.Trojan.Host, &n.Trojan.SNI); err != nil {
			return err
		}
		n.Host = n.Trojan.Host
	case link.KindVMess:
		if n.Vmess == nil {
			return nil
		}
		if err := resolveHostIntoSNI(&n.Vmess.Host, &n.Vmess.SNI); err != nil {
			return err
		}
		n.Host = n.Vmess.Host
	case link.KindSS:
		if n.SS == nil {
			return nil
		}
		// Shadowsocks doesn't use TLS so there's no SNI field to preserve —
		// we just resolve the host in place and pass nil for the SNI sink.
		if err := resolveHostIntoSNI(&n.SS.Host, nil); err != nil {
			return err
		}
		n.Host = n.SS.Host
	case link.KindHysteria2:
		if n.Hysteria2 == nil {
			return nil
		}
		// Hysteria2 is QUIC-over-TLS: carry the original hostname into SNI
		// (sing-box writes it to tls.server_name) so the cert still
		// validates after the host is swapped for a numeric IP.
		if err := resolveHostIntoSNI(&n.Hysteria2.Host, &n.Hysteria2.SNI); err != nil {
			return err
		}
		n.Host = n.Hysteria2.Host
	case link.KindTUIC:
		if n.TUIC == nil {
			return nil
		}
		// TUIC is QUIC-over-TLS — same SNI carry-over as Hysteria2.
		if err := resolveHostIntoSNI(&n.TUIC.Host, &n.TUIC.SNI); err != nil {
			return err
		}
		n.Host = n.TUIC.Host
	case link.KindAnyTLS:
		if n.AnyTLS == nil {
			return nil
		}
		// TLS over TCP: the server's name goes on in SNI, as for Hysteria2.
		if err := resolveHostIntoSNI(&n.AnyTLS.Host, &n.AnyTLS.SNI); err != nil {
			return err
		}
		n.Host = n.AnyTLS.Host
	case link.KindHysteria:
		if n.Hysteria == nil {
			return nil
		}
		// QUIC over TLS — the same SNI carry-over as Hysteria2.
		if err := resolveHostIntoSNI(&n.Hysteria.Host, &n.Hysteria.SNI); err != nil {
			return err
		}
		n.Host = n.Hysteria.Host
	case link.KindJSON:
		if n.JSON == nil {
			return nil
		}
		if err := preResolveJSON(n.JSON); err != nil {
			return err
		}
		n.Host = n.JSON.Host
	}
	return nil
}

func resolveHostIntoSNI(host, sni *string) error {
	if host == nil || *host == "" {
		return nil
	}
	if net.ParseIP(*host) != nil {
		// Already an IP literal — nothing to resolve, SNI stays as-is.
		return nil
	}
	orig := *host
	key := strings.ToLower(orig)

	// Static hosts: user override comes first.
	if hosts := staticHostsSnapshot(); hosts != nil {
		if ip, ok := hosts[key]; ok && net.ParseIP(ip) != nil {
			if sni != nil && *sni == "" {
				*sni = orig
			}
			*host = ip
			return nil
		}
	}

	// Looked up by this program itself, not handed to the system's DNS
	// client. Same servers — the Go resolver reads the ones the system is
	// configured with — but the query leaves from Vair's own process, and that
	// is what the kill-switch lets through. The system's DNS client is a
	// service of its own, and while the block stands and no tunnel is up it is
	// refused, on purpose: every name it looked up used to leave the machine
	// in the clear. A reconnect under a standing block depends on this lookup
	// getting through.
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	ips, err := lookupServerIP(ctx, orig)
	if err != nil {
		return fmt.Errorf("resolve %s: %w", orig, err)
	}
	if len(ips) == 0 {
		return fmt.Errorf("no IPs returned for %s", orig)
	}
	if sni != nil && *sni == "" {
		*sni = orig
	}
	*host = ips[0].String()
	return nil
}

// resolveHostIntoSNI is the protocol-agnostic core of preResolveHost: takes
// pointers to a host and an SNI field, replaces the host in-place with an
// IPv4 literal, and preserves the original hostname in SNI (only if SNI was
// previously empty) so TLS still validates against the right cert.
// serverResolver is the pure-Go resolver: see resolveHostIntoSNI.
var serverResolver = &net.Resolver{PreferGo: true}

// lookupServerIP resolves a VPN server's name, the one lookup that has to
// happen before there is a tunnel.
//
// With DNS leak protection on, through the resolver the Bootstrap DNS setting
// names (Quad9 unless changed) — which is what that setting says it is for.
// This lookup used to go to the system's resolvers, the provider's as a rule,
// whatever the setting said. If that resolver does not answer, the system's
// are asked, the log says so, and for a minute the next connection goes
// straight to them rather than waiting on it again — an AUTO sweep would
// otherwise pay the timeout at every candidate.
func lookupServerIP(ctx context.Context, host string) ([]net.IP, error) {
	key := strings.ToLower(host)
	serverIPCache.Lock()
	c, ok := serverIPCache.m[key]
	serverIPCache.Unlock()
	if ok && time.Now().Before(c.until) {
		return c.ips, nil
	}
	ips, err := lookupServerIPUncached(ctx, host)
	if err == nil && len(ips) > 0 {
		serverIPCache.Lock()
		if len(serverIPCache.m) >= serverIPCacheMax {
			serverIPCache.m = map[string]serverIPs{}
		}
		serverIPCache.m[key] = serverIPs{ips: ips, until: time.Now().Add(serverIPCacheTTL)}
		serverIPCache.Unlock()
	}
	return ips, err
}

// serverIPCache keeps a server's addresses for a minute. Tests resolve the
// name the way a connection does, so a PING ALL of a subscription asks for
// every server in it and AUTO asks again at each sweep — the same names, over
// and over, each a DNS-over-HTTPS exchange of its own.
var serverIPCache = struct {
	sync.Mutex
	m map[string]serverIPs
}{m: map[string]serverIPs{}}

type serverIPs struct {
	ips   []net.IP
	until time.Time
}

const (
	serverIPCacheTTL = time.Minute
	serverIPCacheMax = 4096
)

func lookupServerIPUncached(ctx context.Context, host string) ([]net.IP, error) {
	// With or without leak protection. It was only with, so turning protection
	// off also sent the VPN server's own name to the provider's resolver,
	// which is not what the switch is about: it decides how the names of the
	// sites behind the tunnel are resolved, not this one.
	settingsMu.RLock()
	strict := appSettings.BootstrapStrict
	settingsMu.RUnlock()
	if !strict && !time.Now().After(bootstrapUnreachableUntil.Load().(time.Time)) {
		return serverResolver.LookupIP(ctx, "ip4", host)
	}
	server := bootstrapDNSIP()
	bctx, cancel := context.WithTimeout(ctx, 2500*time.Millisecond)
	ips, err := lookupBootstrap(bctx, server, host)
	cancel()
	if err == nil && len(ips) > 0 {
		return ips, nil
	}
	if dnsNotFound(err) {
		// The bootstrap server answered: there is no such name. Not a reason
		// to ask the system's resolver — the provider's — the same question.
		return nil, err
	}
	if strict {
		// "Bootstrap DNS only": the name is not handed to the system's
		// resolvers, and the connection says why it did not come up.
		return nil, fmt.Errorf("the bootstrap DNS %s did not answer (%v) and the fallback to the system resolver is turned off", server, err)
	}
	bootstrapUnreachableUntil.Store(time.Now().Add(time.Minute))
	vlog("warning", "resolve %s: the bootstrap DNS %s did not answer (%v) — asking the system resolver", host, server, err)
	return serverResolver.LookupIP(ctx, "ip4", host)
}

var bootstrapUnreachableUntil atomic.Value // time.Time

// bootstrapDNSPort is 53; a variable only so a test can stand in a server.
var bootstrapDNSPort = "53"

func init() { bootstrapUnreachableUntil.Store(time.Time{}) }

// bootstrapResolver asks one DNS server, over plain DNS on port 53, from this
// process — the one the kill-switch lets through. Only for a server that does
// not answer DNS over HTTPS (see lookupBootstrap).
func bootstrapResolver(server string) *net.Resolver {
	addr := net.JoinHostPort(server, bootstrapDNSPort)
	return &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, network, addr)
	}}
}

// preResolveJSON is preResolveHost for a raw outbound: the server's name is
// resolved here, by this program, and written into the outbound as an address,
// so the engine never has to look it up — under a standing block its lookups
// would not get out. With TLS, the name moves into the server name the
// certificate is checked against, unless one is already set.
func preResolveJSON(p *link.JSONParams) error {
	host := p.Host
	sni := link.JSONSNI(p)
	before := sni
	if err := resolveHostIntoSNI(&host, &sni); err != nil {
		return err
	}
	if host == p.Host {
		return nil
	}
	link.SetJSONServer(p, host)
	if sni != before && link.JSONUsesTLS(p) {
		link.SetJSONSNI(p, sni)
	}
	p.Host = host
	return nil
}
