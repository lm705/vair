package netprobe

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"time"
)

// LookupIP asks r for host's addresses: IPv4, and IPv6 for a name that has only
// that. IPv4 first, because it works on every network the program meets.
func LookupIP(ctx context.Context, r *net.Resolver, host string) ([]net.IP, error) {
	ips, err := r.LookupIP(ctx, "ip4", host)
	if NoSuchHost(err) {
		if v6, err6 := r.LookupIP(ctx, "ip6", host); err6 == nil && len(v6) > 0 {
			return v6, nil
		}
	}
	return ips, err
}

// PlainResolver asks the DNS server at addr (address:port), over plain DNS from
// this process.
func PlainResolver(addr string) *net.Resolver {
	return &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, network, addr)
	}}
}

// DoHURL is the DNS over HTTPS endpoint (RFC 8484) of the server at an address.
func DoHURL(server string) string {
	return "https://" + net.JoinHostPort(server, "443") + "/dns-query"
}

// NewDoHClient is a client for LookupDoH: no keep-alive, so that no connection
// outlives the network it was made on, and HTTP/2 allowed — Quad9 refuses
// HTTP/1.1.
func NewDoHClient() *http.Client {
	return &http.Client{
		Timeout:   2500 * time.Millisecond,
		Transport: &http.Transport{ForceAttemptHTTP2: true, DisableKeepAlives: true, TLSHandshakeTimeout: 2 * time.Second},
	}
}

// LookupDoH is LookupIP over HTTPS, at the endpoint url.
func LookupDoH(ctx context.Context, c *http.Client, url, host string) ([]net.IP, error) {
	for _, typ := range []uint16{TypeA, TypeAAAA} {
		if ips, err := askDoH(ctx, c, url, host, typ); err != nil || len(ips) > 0 {
			return ips, err
		}
	}
	return nil, ErrNoSuchHost
}

// askDoH asks for host's records of one type with an RFC 8484 POST. No
// addresses and no error: the name exists and has none of that type.
func askDoH(ctx context.Context, c *http.Client, url, host string, typ uint16) ([]net.IP, error) {
	q, err := Query(host, typ)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(q))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/dns-message")
	req.Header.Set("Accept", "application/dns-message")
	resp, err := c.Do(req)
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
	return Answers(body, typ)
}
