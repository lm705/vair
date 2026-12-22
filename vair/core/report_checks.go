package core

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/netip"
	"strings"
	"sync"
	"time"

	"vair/internal/netprobe"
)

// checks.txt: what the report checks at the moment it is saved. The rest of
// the report reads the machine; this asks the network the questions a
// diagnosis asks first, and that issue #7 had to ask by hand one at a time:
// does the system's resolver answer and how fast, does DNS reach the internet
// at all, does a connection get out without any name, how far does a request
// to the check address get by each path, and is the clock right.
//
// Only addresses that are the same for everyone are contacted: the check
// address (the setting, www.gstatic.com by default), the public DNS services
// and github.com's name. Nothing of the user's goes in a request. The checks
// run side by side; the slowest is bounded by reportCheckLimit.

const reportCheckLimit = 6 * time.Second

// reportLookupHosts are the names the system's resolver is asked for besides
// the check address's.
var reportLookupHosts = []string{"www.gstatic.com", "github.com"}

// reportDNSServers are asked directly over UDP, past the system's resolver.
var reportDNSServers = []string{"1.1.1.1", "8.8.8.8", "77.88.8.8"}

// reportTCPTargets are reached without a name: does anything get out at all,
// over IPv4 and over IPv6.
var reportTCPTargets = []string{"1.1.1.1:443", "8.8.8.8:443", "[2606:4700:4700::1111]:443", "[2001:4860:4860::8888]:443"}

func reportChecks() string {
	cs := state.conn.snap()
	checkURL := tunnelCheckURL()
	if cs.Status == ConnConnected {
		checkURL = liveCheckURL(state.conn)
	}
	state.conn.mu.Lock()
	hop := state.conn.hopHTTPPort
	state.conn.mu.Unlock()

	var b strings.Builder
	fmt.Fprintf(&b, "Checked at %s, the connection %s", time.Now().Format("2006-01-02 15:04:05 -0700"), cs.Status)
	if cs.Status == ConnConnected {
		fmt.Fprintf(&b, " (%s)", cs.Mode)
	}
	b.WriteString(". Each check has at most " + fmt.Sprint(reportCheckLimit.Seconds()) + " s.\n")
	if cs.Status == ConnConnected && cs.Mode == ModeTUN {
		// Without this line the next two sections read as the network's own:
		// in TUN mode the engine takes UDP 53 to any server and answers it
		// itself, and the connections go through the tunnel.
		b.WriteString("In TUN mode all of these go into the tunnel: Vair's DNS answers the DNS queries, and the connections go out by the server.\n")
	}

	type part struct {
		title string
		run   func() string
	}
	parts := []part{
		{"Name lookups through the system's resolver", func() string { return reportLookups(checkURL) }},
		{"DNS straight to public servers (UDP 53, past the system's resolver)", reportDNSDirect},
		{"Connections without a name (TCP 443)", reportTCP},
		{"The check address " + checkURL, func() string { return reportCheckPaths(checkURL, cs, hop) }},
	}
	out := make([]string, len(parts))
	var wg sync.WaitGroup
	for i, p := range parts {
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer func() {
				if r := recover(); r != nil {
					out[i] = fmt.Sprintf("  (failed: %v)\n", r)
				}
			}()
			out[i] = p.run()
		}()
	}
	wg.Wait()
	for i, p := range parts {
		b.WriteString("\n── " + p.title + " ──\n")
		b.WriteString(out[i])
	}
	return b.String()
}

// reportLookups asks the system's resolver — what every program uses — for a
// few names, and says how long each took and what kind of address came back:
// one of the tunnel's own (FakeIP: sing-box answered), or a real one.
func reportLookups(checkURL string) string {
	hosts := []string{}
	if h := urlHostAny(checkURL); h != "" {
		if _, err := netip.ParseAddr(h); err != nil {
			hosts = append(hosts, h)
		}
	}
	for _, h := range reportLookupHosts {
		if !containsFold(hosts, h) {
			hosts = append(hosts, h)
		}
	}
	lines := make([]string, len(hosts))
	var wg sync.WaitGroup
	for i, h := range hosts {
		wg.Add(1)
		go func() {
			defer wg.Done()
			ctx, cancel := context.WithTimeout(context.Background(), reportCheckLimit)
			defer cancel()
			start := time.Now()
			addrs, err := net.DefaultResolver.LookupNetIP(ctx, "ip", h)
			took := time.Since(start)
			if err != nil {
				lines[i] = fmt.Sprintf("  %-22s failed after %s: %s\n", h, secs(took), lookupErr(err))
				return
			}
			lines[i] = fmt.Sprintf("  %-22s %s: %s\n", h, secs(took), describeAddrs(addrs))
		}()
	}
	wg.Wait()
	return strings.Join(lines, "")
}

// describeAddrs counts addresses by kind; a FakeIP is shown, since it is
// sing-box's own and says who answered.
func describeAddrs(addrs []netip.Addr) string {
	var v4, v6 int
	var fake []string
	for _, a := range addrs {
		a = a.Unmap()
		if fakeIPv4.Contains(a) || fakeIPv6.Contains(a) {
			fake = append(fake, a.String())
			continue
		}
		if a.Is4() {
			v4++
		} else {
			v6++
		}
	}
	var parts []string
	if v4 > 0 {
		parts = append(parts, fmt.Sprintf("%d IPv4", v4))
	}
	if v6 > 0 {
		parts = append(parts, fmt.Sprintf("%d IPv6", v6))
	}
	if len(fake) > 0 {
		parts = append(parts, "FakeIP "+strings.Join(fake, ", ")+" (sing-box answered)")
	}
	if len(parts) == 0 {
		return "no address"
	}
	return strings.Join(parts, ", ")
}

func lookupErr(err error) string {
	var de *net.DNSError
	if errors.As(err, &de) {
		switch {
		case de.IsNotFound:
			return "no such name"
		case de.IsTimeout:
			return "no answer"
		}
		return de.Err
	}
	return netprobe.Short(err.Error())
}

// reportDNSDirect asks public DNS servers over plain UDP for the default
// check address. An answer within a few milliseconds came from this machine
// or the provider's own box, not from the server asked: something on the way
// answers DNS in its place.
func reportDNSDirect() string {
	lines := make([]string, len(reportDNSServers))
	var wg sync.WaitGroup
	for i, srv := range reportDNSServers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			took, addrs, err := reportDNSQuery(srv, "www.gstatic.com", reportCheckLimit)
			switch {
			case err != nil && took > 0:
				lines[i] = fmt.Sprintf("  %-12s %s: %s\n", srv, secs(took), netprobe.Short(err.Error()))
			case err != nil:
				lines[i] = fmt.Sprintf("  %-12s %s\n", srv, netprobe.Short(err.Error()))
			default:
				lines[i] = fmt.Sprintf("  %-12s %s: %s\n", srv, secs(took), describeAddrs(addrs))
			}
		}()
	}
	wg.Wait()
	return strings.Join(lines, "")
}

// reportDNSQuery sends one A query over UDP (netprobe.QueryA, with an id of its
// own) and reads the answer (netprobe.AnswersA).
func reportDNSQuery(server, name string, limit time.Duration) (time.Duration, []netip.Addr, error) {
	q, err := netprobe.QueryA(name)
	if err != nil {
		return 0, nil, err
	}
	rand.Read(q[:2]) //nolint:errcheck
	c, err := net.DialTimeout("udp", net.JoinHostPort(server, "53"), limit)
	if err != nil {
		return 0, nil, err
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(limit)) //nolint:errcheck
	start := time.Now()
	if _, err := c.Write(q); err != nil {
		return 0, nil, err
	}
	buf := make([]byte, 1500)
	for {
		n, err := c.Read(buf)
		if err != nil {
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				return 0, nil, fmt.Errorf("no answer within %s", secs(limit))
			}
			return 0, nil, err
		}
		if n < 12 || buf[0] != q[0] || buf[1] != q[1] {
			continue // not ours
		}
		took := time.Since(start)
		ips, err := netprobe.AnswersA(buf[:n])
		var addrs []netip.Addr
		for _, ip := range ips {
			if a, ok := netip.AddrFromSlice(ip); ok {
				addrs = append(addrs, a.Unmap())
			}
		}
		return took, addrs, err
	}
}

// reportTCP opens a connection to public addresses without a name, over IPv4
// and IPv6: whether anything gets out at all, without DNS in the way.
func reportTCP() string {
	lines := make([]string, len(reportTCPTargets))
	var wg sync.WaitGroup
	for i, t := range reportTCPTargets {
		wg.Add(1)
		go func() {
			defer wg.Done()
			start := time.Now()
			c, err := net.DialTimeout("tcp", t, reportCheckLimit)
			if err != nil {
				lines[i] = fmt.Sprintf("  %-30s failed after %s: %s\n", t, secs(time.Since(start)), netprobe.Short(err.Error()))
				return
			}
			c.Close()
			lines[i] = fmt.Sprintf("  %-30s connected in %s\n", t, secs(time.Since(start)))
		}()
	}
	wg.Wait()
	return strings.Join(lines, "")
}

// reportCheckPaths asks for the check address by every path there is now:
// the system's own (in TUN, the tunnel), Vair's local proxy, and the hybrid
// session's xray, around the tunnel. Each says how far it got, step by step,
// and the first answer's Date says how far the clock is off.
func reportCheckPaths(checkURL string, cs ConnState, hop int) string {
	type path struct {
		name string
		tr   *http.Transport
		via  bool
	}
	direct := &http.Transport{Proxy: nil, DialContext: (&net.Dialer{Timeout: reportCheckLimit}).DialContext, TLSHandshakeTimeout: reportCheckLimit}
	name := "the system's path"
	if cs.Status == ConnConnected && cs.Mode == ModeTUN {
		name = "the system's path (the tunnel)"
	}
	paths := []path{{name, direct, false}}
	if cs.Status == ConnConnected && cs.HTTPPort > 0 {
		u, p := proxyHttpCreds()
		paths = append(paths, path{fmt.Sprintf("Vair's local proxy (port %d)", cs.HTTPPort), makeSharedTransport(cs.HTTPPort, u, p), true})
	}
	if cs.Status == ConnConnected && hop > 0 {
		paths = append(paths, path{"xray, around the tunnel", makeSharedTransport(hop, proxyAuthUser, proxyAuthPass), true})
	}
	lines := make([]string, len(paths))
	dates := make([]string, len(paths))
	var wg sync.WaitGroup
	for i, p := range paths {
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer p.tr.CloseIdleConnections()
			lines[i], dates[i] = reportOneCheck(p.tr, p.via, checkURL)
			lines[i] = fmt.Sprintf("  %s: %s\n", p.name, lines[i])
		}()
	}
	wg.Wait()
	out := strings.Join(lines, "")
	for _, d := range dates {
		if d != "" {
			return out + reportClock(d)
		}
	}
	return out + "  The clock: no answer carried the time.\n"
}

// reportOneCheck makes one request and says how it went, step by step.
func reportOneCheck(tr *http.Transport, viaProxy bool, checkURL string) (line, date string) {
	client := &http.Client{
		Transport:     tr,
		Timeout:       reportCheckLimit,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	req, err := http.NewRequest("GET", checkURL, nil)
	if err != nil {
		return netprobe.Short(err.Error()), ""
	}
	pt := &netprobe.Trace{ViaProxy: viaProxy}
	req = req.WithContext(httptrace.WithClientTrace(req.Context(), pt.ClientTrace()))
	start := time.Now()
	resp, err := client.Do(req)
	if err != nil {
		return pt.Why(err, client.Timeout), ""
	}
	io.Copy(io.Discard, io.LimitReader(resp.Body, 4096)) //nolint:errcheck
	resp.Body.Close()
	return pt.Succeeded(fmt.Sprintf("HTTP %d, %s in all", resp.StatusCode, secs(time.Since(start)))), resp.Header.Get("Date")
}

// reportClock compares this machine's clock with the time an answer carried.
// Shadowsocks 2022 refuses a client more than 30 s off, VMess more than 90 s,
// and certificates fail when the date is wrong.
func reportClock(date string) string {
	t, err := http.ParseTime(date)
	if err != nil {
		return "  The clock: the answer's time could not be read.\n"
	}
	off := time.Since(t).Round(time.Second)
	zone, _ := time.Now().Zone()
	s := fmt.Sprintf("  The clock: this computer is %s the check address's (to a second; time zone %s)", clockOffset(off), zone)
	if off > 30*time.Second || off < -30*time.Second {
		s += " — off by more than 30 s: Shadowsocks 2022 refuses that, VMess past 90 s"
	}
	return s + ".\n"
}

func clockOffset(d time.Duration) string {
	switch {
	case d > 2*time.Second:
		return d.String() + " ahead of"
	case d < -2*time.Second:
		return (-d).String() + " behind"
	}
	return "even with"
}

func secs(d time.Duration) string { return fmt.Sprintf("%.2f s", d.Seconds()) }

// urlHostAny is the host of an http or https address.
func urlHostAny(u string) string {
	l := strings.ToLower(u)
	for _, p := range []string{"https://", "http://"} {
		if rest, ok := strings.CutPrefix(l, p); ok {
			if i := strings.IndexAny(rest, "/?#"); i >= 0 {
				rest = rest[:i]
			}
			if h, _, err := net.SplitHostPort(rest); err == nil {
				return strings.Trim(h, "[]")
			}
			return strings.Trim(rest, "[]")
		}
	}
	return ""
}

func containsFold(list []string, s string) bool {
	for _, x := range list {
		if strings.EqualFold(x, s) {
			return true
		}
	}
	return false
}
