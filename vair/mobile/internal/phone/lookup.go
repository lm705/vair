package phone

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"time"

	"vair/internal/enginecfg"
	"vair/internal/netprobe"
	"vair/mobile/internal/settings"
)

// AskNamesOf sets who answers for the names Vair itself needs around the tunnel:
// the servers', and a subscription's before there is a server. It is the address
// of a DNS over HTTPS server, or settings.NetworkDNS.
func (p *Phone) AskNamesOf(server string) { p.names.Store(&server) }

// Resolver looks names up, over one connection for all of them. It is closed
// when they are done: a connection left open outlives the network it was made on.
type Resolver struct {
	phone  *Phone
	client *http.Client
	server string // as AskNamesOf was told
}

func (p *Phone) Resolver() *Resolver {
	return &Resolver{p, &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{
		ForceAttemptHTTP2: true, DialContext: p.Dialer().DialContext,
	}}, *p.names.Load()}
}

// Private is a server that can be asked for a name over HTTPS: the one set, or the
// usual one when that is the network's.
func (r *Resolver) Private() string {
	if r.server == settings.NetworkDNS {
		return settings.DefaultDirectDNS
	}
	return r.server
}

func (r *Resolver) Close() { r.client.CloseIdleConnections() }

// Lookup asks the server the user has set for a name, and the network's own
// resolver for a name nobody else can know. An address is its own answer.
func (r *Resolver) Lookup(ctx context.Context, name string) ([]net.IP, error) {
	if ip := net.ParseIP(name); ip != nil {
		return []net.IP{ip}, nil
	}
	ask := r.overHTTPS
	who := r.server
	if who == settings.NetworkDNS || enginecfg.LocalName(name) {
		ask, who = r.local, "the network's DNS"
	} else if u, err := url.Parse(who); err == nil {
		who = u.Hostname()
	}
	ips, err := ask(ctx, name)
	if err != nil {
		return nil, &notFound{name, who, err}
	}
	return ips, nil
}

// notFound is a name without an address. It says so in words for the window,
// which the question's own address does not belong to.
type notFound struct {
	name string
	who  string // was asked
	err  error
}

func (e *notFound) Unwrap() error { return e.err }

func (e *notFound) Error() string {
	why := e.err
	var late net.Error
	var asked *url.Error
	switch {
	case netprobe.NoSuchHost(e.err):
		why = errors.New("there is no such name")
	case errors.As(e.err, &late) && late.Timeout():
		why = errors.New(e.who + " does not answer")
	case errors.As(e.err, &asked):
		why = asked.Err
	}
	return fmt.Sprintf("%s was not found: %v", e.name, why)
}

// overHTTPS asks twice: a connection cut short gets one more try.
func (r *Resolver) overHTTPS(ctx context.Context, name string) (ips []net.IP, err error) {
	for range 2 {
		ips, err = netprobe.LookupDoH(ctx, r.client, r.server, name)
		if err == nil && len(ips) == 0 {
			err = netprobe.ErrNoSuchHost
		}
		if err == nil || netprobe.NoSuchHost(err) || ctx.Err() != nil {
			break
		}
	}
	return ips, err
}

func (r *Resolver) local(ctx context.Context, name string) ([]net.IP, error) {
	err := fmt.Errorf("the network has no DNS server")
	for _, server := range r.phone.DNS() {
		resolver := &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return r.phone.Dialer().DialContext(ctx, network, net.JoinHostPort(server, "53"))
		}}
		var ips []net.IP
		if ips, err = netprobe.LookupIP(ctx, resolver, name); err == nil && len(ips) > 0 {
			return ips, nil
		}
	}
	return nil, err
}

// Dial connects to a site around the tunnel, with its name looked up as above.
func (p *Phone) Dial(ctx context.Context, network, addr string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	r := p.Resolver()
	defer r.Close()
	ips, err := r.Lookup(ctx, host)
	if err != nil {
		return nil, err
	}
	for _, ip := range ips {
		var c net.Conn
		if c, err = p.Dialer().DialContext(ctx, network, net.JoinHostPort(ip.String(), port)); err == nil {
			return c, nil
		}
	}
	return nil, err
}
