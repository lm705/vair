package core

import (
	"context"
	"fmt"
	"net"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"vair/internal/enginecfg"
	"vair/internal/link"

	"vair/internal/netprobe"
)

// Resolving a server's name before the engine starts.

// preResolveHost replaces the server's name in a node with an address, and
// keeps the name as the SNI, so that TLS still asks for the right server
// and checks its certificate against the name.
//
// Done here, and not by the engine: it is one lookup whose resolver Vair
// chooses (lookupServerIP) and whose failure it can explain, and under a
// kill-switch or strict_route the engine's own question to the system's
// resolver would not get out. A server given by its address is left alone.
//
// Static hosts come before DNS, so a server can be pinned to an address when
// its name does not resolve.
func preResolveHost(n *link.Node) error { return nameLookup(lookupServerIP).resolve(n) }

// nameLookup is where a server's name is asked for.
type nameLookup func(ctx context.Context, host string) ([]net.IP, error)

func (look nameLookup) resolve(n *link.Node) error {
	if n == nil {
		return nil
	}
	// A TLS link without sni= presents the Host header's name, as v2rayN does
	// (StreamParams.TLSServerName) — before the server's address can be put
	// there below, which would otherwise win.
	sp := n.Stream()
	if sp != nil && sp.Security == "tls" && sp.SNI == "" {
		sp.SNI = sp.TLSServerName()
	}
	if sp != nil {
		defer keepHostHeader(sp, n.Host)
	}
	if d := n.XHTTPDownload(); d.Address() != "" {
		ip := d.Address()
		if err := look.intoSNI(&ip, nil); err != nil {
			return err
		}
		if ip != d.Address() {
			d.SetAddress(ip)
		}
	}
	defer n.EachECH(privateECH) // after the lookup, which shows whether the bootstrap DNS answers
	switch n.Kind {
	case link.KindVLESS:
		if n.Vless == nil {
			return nil
		}
		if err := look.intoSNI(&n.Vless.Host, &n.Vless.SNI); err != nil {
			return err
		}
		n.Host = n.Vless.Host
	case link.KindTrojan:
		if n.Trojan == nil {
			return nil
		}
		if err := look.intoSNI(&n.Trojan.Host, &n.Trojan.SNI); err != nil {
			return err
		}
		n.Host = n.Trojan.Host
	case link.KindVMess:
		if n.Vmess == nil {
			return nil
		}
		if err := look.intoSNI(&n.Vmess.Host, &n.Vmess.SNI); err != nil {
			return err
		}
		n.Host = n.Vmess.Host
	case link.KindSS:
		if n.SS == nil {
			return nil
		}
		// Shadowsocks doesn't use TLS so there's no SNI field to preserve —
		// we just resolve the host in place and pass nil for the SNI sink.
		if err := look.intoSNI(&n.SS.Host, nil); err != nil {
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
		if err := look.intoSNI(&n.Hysteria2.Host, &n.Hysteria2.SNI); err != nil {
			return err
		}
		n.Host = n.Hysteria2.Host
	case link.KindTUIC:
		if n.TUIC == nil {
			return nil
		}
		// TUIC is QUIC-over-TLS — same SNI carry-over as Hysteria2.
		if err := look.intoSNI(&n.TUIC.Host, &n.TUIC.SNI); err != nil {
			return err
		}
		n.Host = n.TUIC.Host
	case link.KindAnyTLS:
		if n.AnyTLS == nil {
			return nil
		}
		// TLS over TCP: the server's name goes on in SNI, as for Hysteria2.
		if err := look.intoSNI(&n.AnyTLS.Host, &n.AnyTLS.SNI); err != nil {
			return err
		}
		n.Host = n.AnyTLS.Host
	case link.KindHysteria:
		if n.Hysteria == nil {
			return nil
		}
		// QUIC over TLS — the same SNI carry-over as Hysteria2.
		if err := look.intoSNI(&n.Hysteria.Host, &n.Hysteria.SNI); err != nil {
			return err
		}
		n.Host = n.Hysteria.Host
	case link.KindWireGuard:
		if n.WireGuard == nil {
			return nil
		}
		// No name in a WireGuard handshake: the address is all there is.
		if err := look.intoSNI(&n.WireGuard.Host, nil); err != nil {
			return err
		}
		n.Host = n.WireGuard.Host
	case link.KindSOCKS, link.KindHTTP:
		if n.Proxy == nil {
			return nil
		}
		var sni *string
		if n.Proxy.TLS {
			sni = &n.Proxy.SNI
		}
		if err := look.intoSNI(&n.Proxy.Host, sni); err != nil {
			return err
		}
		n.Host = n.Proxy.Host
	case link.KindJSON:
		if n.JSON == nil {
			return nil
		}
		if err := look.resolveJSON(n.JSON); err != nil {
			return err
		}
		n.Host = n.JSON.Host
	}
	return nil
}

// resolveServers is preResolveHost for the servers of a connection or a test,
// not waited for any longer than ctx: the lookup then ends by itself, and the
// nodes are not to be used again.
func resolveServers(ctx context.Context, nodes ...*link.Node) error {
	return nameLookup(lookupServerIP).resolveAll(ctx, nodes...)
}

func (look nameLookup) resolveAll(ctx context.Context, nodes ...*link.Node) error {
	done := make(chan error, 1)
	go func() {
		for _, n := range nodes {
			if err := look.resolve(n); err != nil {
				if len(nodes) > 1 {
					err = fmt.Errorf("%s: %w", n.Name, err)
				}
				done <- err
				return
			}
		}
		done <- nil
	}()
	select {
	case err := <-done:
		return err
	case <-ctx.Done():
		return ctx.Err()
	}
}

// keepHostHeader writes down the Host header a link leaves out, for the
// transports that send one. An engine takes it from the TLS name, or from the
// address of the server, and the address is not a name any more: a CDN asked
// for "192.0.2.1" does not know whose site it is.
func keepHostHeader(sp *link.StreamParams, server string) {
	switch sp.TransportName() {
	case "ws", "httpupgrade", "xhttp", "h2":
	default:
		return
	}
	if sp.Host2 != "" {
		return
	}
	if sp.Security == "tls" || sp.Security == "reality" {
		sp.Host2 = sp.SNI
	} else if net.ParseIP(server) == nil {
		sp.Host2 = server
	}
}

// resolveHostIntoSNI is the protocol-agnostic core of preResolveHost: takes
// pointers to a host and an SNI field, replaces the host in-place with an
// address, and preserves the original hostname in SNI (only if SNI was
// previously empty) so TLS still validates against the right cert.
func (look nameLookup) intoSNI(host, sni *string) error {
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
	ips, err := look(ctx, orig)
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

// serverResolver asks the system's DNS servers, from this process.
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
	return lookupOnce(ctx, host, lookupServerIPUncached)
}

// lookupOnce has look asked for a name that has not been looked up lately.
func lookupOnce(ctx context.Context, host string, look nameLookup) ([]net.IP, error) {
	key := strings.ToLower(host)
	serverIPCache.Lock()
	c, ok := serverIPCache.m[key]
	serverIPCache.Unlock()
	age := time.Since(c.at)
	if ok && (age < serverIPCacheTTL || age < serverIPKept && silentTunnel.Load() > 0) {
		return c.ips, nil
	}
	ips, err := look(ctx, host)
	if err == nil && len(ips) > 0 {
		serverIPCache.Lock()
		if len(serverIPCache.m) >= serverIPCacheMax {
			serverIPCache.m = map[string]serverIPs{}
		}
		serverIPCache.m[key] = serverIPs{ips: ips, at: time.Now()}
		serverIPCache.Unlock()
	}
	return ips, err
}

// lookupsInTunnel reports whether this program's own lookups go through a server.
func lookupsInTunnel() bool {
	cs := state.conn.snap()
	return cs.Status == ConnConnected && cs.Mode == ModeTUN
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
	ips []net.IP
	at  time.Time
}

const (
	serverIPCacheTTL = time.Minute
	serverIPKept     = 24 * time.Hour // for silentTunnel
	serverIPCacheMax = 4096
)

// underBlockLookups is lookupsUnderBlock; a variable only for tests.
var underBlockLookups = lookupsUnderBlock

func lookupServerIPUncached(ctx context.Context, host string) ([]net.IP, error) {
	if enginecfg.LocalName(host) {
		// A proxy on this computer or in its network. No public server has the
		// answer; the system does — its hosts file, the router, mDNS.
		return netprobe.LookupIP(ctx, net.DefaultResolver, host)
	}
	// With or without leak protection. It was only with, so turning protection
	// off also sent the VPN server's own name to the provider's resolver,
	// which is not what the switch is about: it decides how the names of the
	// sites behind the tunnel are resolved, not this one.
	settingsMu.RLock()
	strict := appSettings.BootstrapStrict
	settingsMu.RUnlock()
	way, underBlock := underBlockLookups()
	if !underBlock {
		way = ownWay
	}
	if !strict && !underBlock && !time.Now().After(bootstrapUnreachableUntil.Load().(time.Time)) {
		return netprobe.LookupIP(ctx, serverResolver, host)
	}
	server := bootstrapDNSIP()
	bctx, cancel := context.WithTimeout(ctx, 2500*time.Millisecond)
	ips, err := way.lookup(bctx, server, host)
	cancel()
	if err == nil && len(ips) > 0 {
		return ips, nil
	}
	if netprobe.NoSuchHost(err) {
		// The bootstrap server answered: there is no such name. Not a reason
		// to ask the system's resolver — the provider's — the same question.
		return nil, err
	}
	if underBlock {
		// The system's resolvers are behind the block, the router's included.
		return nil, fmt.Errorf("the bootstrap DNS %s did not answer (%v), and the kill-switch holds every other question back", server, err)
	}
	if strict {
		// "Bootstrap DNS only": the name is not handed to the system's
		// resolvers, and the connection says why it did not come up.
		return nil, fmt.Errorf("the bootstrap DNS %s did not answer (%v) and the fallback to the system resolver is turned off", server, err)
	}
	// Asked through a server that has died it is no fault of the resolver's.
	if !lookupsInTunnel() {
		bootstrapUnreachableUntil.Store(time.Now().Add(time.Minute))
	}
	vlog("warning", "resolve %s: the bootstrap DNS %s did not answer (%v) — asking the system resolver", host, server, err)
	return netprobe.LookupIP(ctx, serverResolver, host)
}

var bootstrapUnreachableUntil atomic.Value // time.Time

// bootstrapDNSPort is 53; a variable only so a test can stand in a server.
var bootstrapDNSPort = "53"

func init() { bootstrapUnreachableUntil.Store(time.Time{}) }

// bootstrapResolver asks one DNS server, over plain DNS on port 53, from this
// process — the one the kill-switch lets through. Only for a server that does
// not answer DNS over HTTPS (see bootstrapWay.lookup).
func bootstrapResolver(server string) *net.Resolver {
	return netprobe.PlainResolver(net.JoinHostPort(server, bootstrapDNSPort))
}

// resolveJSON is resolve for a raw outbound: the server's name is
// resolved here, by this program, and written into the outbound as an address,
// so the engine never has to look it up — under a standing block its lookups
// would not get out. With TLS, the name moves into the server name the
// certificate is checked against, unless one is already set.
func (look nameLookup) resolveJSON(p *link.JSONParams) error {
	host := p.Host
	sni := link.JSONSNI(p)
	before := sni
	if err := look.intoSNI(&host, &sni); err != nil {
		return err
	}
	if host == p.Host {
		return nil
	}
	link.KeepJSONHostHeader(p, p.Host) // as keepHostHeader does for links
	link.SetJSONServer(p, host)
	if sni != before && link.JSONUsesTLS(p) {
		link.SetJSONSNI(p, sni)
	}
	p.Host = host
	return nil
}

// privateECH is an ech= value whose lookup says nothing to anyone on the path.
// xray can be told to look a server's ECH keys up itself, "name+https://…" or
// "name+udp://…". A question over udp:// carries the name ECH is there to hide,
// in the clear; and a resolver given by its name has to be looked up first, in
// the system's DNS, which a tunnel sends into itself. Both are asked of the
// Bootstrap DNS over HTTPS instead, as the server's own name is; so is a
// resolver at an IPv6 address while IPv6 is blocked.
func privateECH(v string) string {
	name, resolver := "", v
	if i := strings.LastIndex(v, "+"); i >= 0 {
		name, resolver = v[:i+1], v[i+1:]
	}
	u, err := url.Parse(resolver)
	if err != nil || !strings.Contains(resolver, "://") {
		return v // the keys themselves, not a place to ask for them
	}
	overIPv6 := ipv6Mode() == enginecfg.IPv6Blocked && enginecfg.PublicIPv6(u.Hostname())
	if ip := net.ParseIP(u.Hostname()); ip != nil && !overIPv6 && (u.Scheme == "https" || ip.IsLoopback() || ip.IsPrivate()) {
		return v
	}
	settingsMu.RLock()
	strict := appSettings.BootstrapStrict
	settingsMu.RUnlock()
	server := bootstrapDNSIP()
	switch {
	case overIPv6:
		if !speaksDoH(server) {
			server = defaultBootstrapDNS
		}
	case !speaksDoH(server) || !strict && time.Now().Before(bootstrapUnreachableUntil.Load().(time.Time)):
		return v
	}
	return name + enginecfg.DNSServer{Type: "https", Host: server, Path: "/dns-query"}.URL()
}
