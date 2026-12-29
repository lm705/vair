package leaks

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"strings"

	"vair/mobile/internal/fetch"
)

// Page4 and Page6 say which address they were asked from. They are asked for by
// address, so that it is known whether over IPv4 or IPv6, and are Cloudflare's.
var (
	Page4 = "https://1.1.1.1/cdn-cgi/trace"
	Page6 = "https://[2606:4700:4700::1111]/cdn-cgi/trace"
)

var isCountry = regexp.MustCompile(`^[A-Z]{2}$`)

var errNoAddress = errors.New("the answer had no address in it")

func (w Ways) sites(ctx context.Context) Finding {
	f := w.page(ctx, Page4, false)
	f.What = Sites
	return f
}

func (w Ways) ipv6(ctx context.Context) Finding {
	f := w.page(ctx, Page6, w.PastIPv6)
	f.What = IPv6
	if f.Address == "" { // for an app there is none
		f.Verdict, f.Why = Shut, ""
	}
	return f
}

// page asks a page for the address it sees, as an app would. past says that such a
// connection does not come into the tunnel, by the settings.
func (w Ways) page(ctx context.Context, page string, past bool) Finding {
	f := Finding{Verdict: Unknown, Why: Silent}
	u, err := url.Parse(page)
	if err != nil {
		return f
	}
	ctx, cancel := context.WithTimeout(ctx, askTime)
	defer cancel()
	port := u.Port()
	if port == "" {
		port = u.Scheme
	}
	c, err := new(net.Dialer).DialContext(ctx, "tcp", net.JoinHostPort(u.Hostname(), port))
	if err != nil {
		return f
	}
	defer c.Close()
	// It stays open until the tunnel has been asked about it.
	at, country, err := see(ctx, func(context.Context, string, string) (net.Conn, error) { return kept{c}, nil }, page)
	if err != nil {
		return f
	}
	f.Address, f.Country, f.Why = at.String(), country, ""
	return w.judge(f, past || w.Direct("tcp", addrPort(c.LocalAddr()), addrPort(c.RemoteAddr())), func() (netip.Addr, error) {
		at, _, err := see(ctx, w.Server, page)
		return at, err
	})
}

// kept is a connection that is somebody else's to close.
type kept struct{ net.Conn }

func (kept) Close() error { return nil }

// see asks a page which address it sees.
func see(ctx context.Context, through fetch.Dial, page string) (at netip.Addr, country string, err error) {
	tr := fetch.Transport(through)
	defer tr.CloseIdleConnections()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, page, nil)
	if err != nil {
		return at, "", err
	}
	resp, err := (&http.Client{Transport: tr}).Do(req)
	if err != nil {
		return at, "", err
	}
	defer resp.Body.Close()
	text, err := io.ReadAll(io.LimitReader(resp.Body, 16<<10))
	if err != nil {
		return at, "", err
	}
	for line := range strings.Lines(string(text)) {
		switch name, value, _ := strings.Cut(strings.TrimSpace(line), "="); name {
		case "ip":
			at, _ = netip.ParseAddr(value)
		case "loc":
			if isCountry.MatchString(value) { // Tor is "T1" to Cloudflare
				country = value
			}
		}
	}
	if !at.IsValid() {
		return at, "", errNoAddress
	}
	return at.Unmap(), country, nil
}

func addrPort(a net.Addr) netip.AddrPort {
	at, _ := netip.ParseAddrPort(a.String())
	return netip.AddrPortFrom(at.Addr().Unmap(), at.Port())
}
