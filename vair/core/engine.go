package core

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"vair/internal/enginecfg"

	"vair/internal/osutil"
)

// bootstrapDNSIP returns just the IP component of the bootstrap DNS
// setting. If the user wrote a full URL like "https://9.9.9.9/...",
// strip it back to the host so sing-box's "udp" server type can use
// it directly.
func bootstrapDNSIP() string {
	return enginecfg.PlainDNSAddress("bootstrap", currentBootstrapDNS(), defaultBootstrapDNS)
}

// ─────────────────────────── helpers ─────────────────────────────

func findFreePort() (int, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return 0, err
	}
	port := ln.Addr().(*net.TCPAddr).Port
	ln.Close()
	return port, nil
}

func portFree(port int) bool {
	ln, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", port))
	if err != nil {
		return false
	}
	ln.Close()
	return true
}

func waitForPort(port int, deadline time.Time) bool {
	addr := fmt.Sprintf("127.0.0.1:%d", port)
	for time.Now().Before(deadline) {
		if c, err := net.DialTimeout("tcp", addr, 200*time.Millisecond); err == nil {
			c.Close()
			return true
		}
		time.Sleep(80 * time.Millisecond)
	}
	return false
}

// makeSharedTransport builds an http.Transport that proxies through the local
// HTTP proxy on httpPort. When user != "" it embeds Basic-auth credentials in
// the proxy URL — needed for the live-connection health probe once the user
// enables HTTP-proxy auth (the throwaway test proxies pass "" here, so no auth).
func makeSharedTransport(httpPort int, user, pass string) *http.Transport {
	proxyURL, _ := url.Parse(fmt.Sprintf("http://127.0.0.1:%d", httpPort))
	if user != "" {
		proxyURL.User = url.UserPassword(user, pass)
	}
	return &http.Transport{
		Proxy: http.ProxyURL(proxyURL), DisableKeepAlives: false, ForceAttemptHTTP2: false,
		// Track the warm-up budget: the priming request's TLS/Reality handshake
		// goes through this transport, so a tight handshake timeout would defeat
		// a raised warm-up setting for "slow to connect" servers.
		MaxIdleConnsPerHost: 4, TLSHandshakeTimeout: currentWarmupTimeout(),
		DialContext: (&net.Dialer{Timeout: dialTimeout, KeepAlive: 30 * time.Second}).DialContext,
	}
}

// autoProbeURL is the built-in tunnel check address (Settings → Connection,
// "Tunnel check address", picks another — tunnelCheckURL): a tiny 204 with no
// body, on a foreign host. HTTPS is used deliberately: the plain-HTTP
// connectivitycheck host routes/throttles unpredictably (observed 300–800ms),
// while www.gstatic.com over TLS tracks the real path latency (~100–200ms) and
// reuses the kept-alive connection so the handshake cost is paid only once. It
// is not the PING address (Settings → Testing): that one measures
// configurations through test engines, this one the live connection.
// A var, not a const, only so a test can point it at a local server: nothing in
// the program writes it.
var autoProbeURL = "https://www.gstatic.com/generate_204"

// tunnelCheckURL is the address the live connection is checked with: the
// setting, or autoProbeURL. A running connection keeps the one it was started
// with (sessionFacts.CheckURL): its routes were written for that one.
func tunnelCheckURL() string {
	settingsMu.RLock()
	u := appSettings.TunnelCheckURL
	settingsMu.RUnlock()
	return checkURLOr(u)
}

// checkURLOr is the stored setting as the check uses it. Callers that already
// hold the settings lock pass the field themselves.
func checkURLOr(stored string) string {
	if u := strings.TrimSpace(stored); u != "" && validTestURL(u) {
		return u
	}
	return autoProbeURL
}

func probeLiveTunnel(cm *connManager) (bool, time.Duration) {
	ok, rtt, _ := probeLiveTunnelWhy(cm)
	return ok, rtt
}

// liveCheckURL is the address the live connection is checked against: the one
// it was started with. Its routes take that one through the tunnel, and a
// changed setting waits for the next connection.
func liveCheckURL(cm *connManager) string {
	u := tunnelCheckURL()
	cm.mu.Lock()
	if f := cm.startedWith; f != nil && f.CheckURL != "" {
		u = f.CheckURL
	}
	cm.mu.Unlock()
	return u
}

// probeLiveTunnelWhy is probeLiveTunnel with the reason a failed check failed:
// how far its last request got (probeTrace.why). Empty when it passed.
func probeLiveTunnelWhy(cm *connManager) (bool, time.Duration, string) {
	cs := cm.snap()
	if cs.Status != ConnConnected {
		return true, 0, ""
	}
	var tr *http.Transport
	if cs.Mode == ModeProxy {
		if cs.HTTPPort <= 0 {
			return true, 0, ""
		}
		// The live proxy carries the user's HTTP-auth credentials (when enabled),
		// so the probe must authenticate to its own proxy or it 407s and the
		// candidate looks dead.
		hu, hp := proxyHttpCreds()
		tr = makeSharedTransport(cs.HTTPPort, hu, hp) // keep-alive ON
	} else {
		// TUN: all system traffic routes through the tunnel, so a direct
		// request measures the live connection. Keep-alive ON so the warm-up
		// request below amortises the TLS handshake before we measure.
		tr = &http.Transport{
			Proxy:               nil,
			DisableKeepAlives:   false,
			ForceAttemptHTTP2:   true,
			MaxIdleConns:        2,
			TLSHandshakeTimeout: warmupTimeout,
			DialContext:         (&net.Dialer{Timeout: dialTimeout, KeepAlive: 30 * time.Second}).DialContext,
		}
	}
	defer tr.CloseIdleConnections()
	// 4s per attempt: long enough for a slow-but-alive hop, short enough that a
	// dead config (warm-up + retry) is caught well inside a 15s health interval.
	client := &http.Client{
		Transport:     tr,
		Timeout:       4 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	probeURL := liveCheckURL(cm)
	// Why the last failed request failed. Only the check that ends a session
	// says it out loud; the rest of the callers drop it.
	why := ""
	// One small helper: GET the probe URL, drain+close, return (statusOK, rtt, err).
	do := func() (bool, time.Duration, error) {
		req, err := http.NewRequest("GET", probeURL, nil)
		if err != nil {
			why = shortErr(err.Error())
			return false, 0, err
		}
		pt := &probeTrace{viaProxy: cs.Mode == ModeProxy}
		req = req.WithContext(httptrace.WithClientTrace(req.Context(), pt.clientTrace()))
		start := time.Now()
		resp, err := client.Do(req)
		if err != nil {
			why = pt.why(err, client.Timeout)
			return false, 0, err
		}
		rtt := time.Since(start)
		io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		resp.Body.Close()
		if resp.StatusCode >= 500 {
			why = fmt.Sprintf("the check address answered HTTP %d", resp.StatusCode)
		}
		return resp.StatusCode < 500, rtt, nil
	}
	// Warm-up: establishes the (TLS) connection so the measured request reuses it
	// via keep-alive — the measured rtt then reflects the network round-trip, not
	// the handshake, matching what the manual ping reports. If the warm-up fails,
	// retry once: two cold failures in a row mean the link genuinely can't pass
	// traffic, so we don't waste a third attempt on the measurement.
	if _, _, err := do(); err != nil {
		if _, _, err2 := do(); err2 != nil {
			return false, 0, why
		}
	}
	// Measured request over the now-warm connection, with one retry so a single
	// transient blip (TCP reset, momentary loss) isn't counted as a failure.
	ok, rtt, err := do()
	if err != nil {
		if ok2, rtt2, err2 := do(); err2 == nil {
			if ok2 {
				why = ""
			}
			return ok2, rtt2, why
		}
		return false, 0, why
	}
	if ok {
		why = ""
	}
	return ok, rtt, why
}

// probeTrace follows one check request through its steps, so that a failure
// can say where it stopped. "No traffic" covered four different faults: a name
// that never resolves (a DNS client or a DNS filter that holds the query), a
// connection that never completes (something that drops it before it reaches
// the tunnel), a TLS handshake nobody answers, and a server that answers with
// an error. Each has a different culprit, and the log could not tell them
// apart.
//
// The callbacks run on the transport's goroutines — the dial is one of its
// own, and several connection attempts can overlap — hence the lock.
type probeTrace struct {
	// viaProxy: the request goes to a local proxy, so the connection the trace
	// sees is the one to that proxy, not to the check address.
	viaProxy bool

	mu                 sync.Mutex
	host               string
	dnsStart, dnsDone  time.Time
	dnsAddr            string
	dnsErr             error
	connAddr           string
	connStart, connEnd time.Time
	connErr            error
	tlsStart, tlsEnd   time.Time
	tlsErr             error
	reused             bool
	wrote              bool
}

func (p *probeTrace) clientTrace() *httptrace.ClientTrace {
	at := func(f func(now time.Time)) {
		now := time.Now()
		p.mu.Lock()
		f(now)
		p.mu.Unlock()
	}
	return &httptrace.ClientTrace{
		DNSStart: func(i httptrace.DNSStartInfo) {
			at(func(now time.Time) { p.host, p.dnsStart = i.Host, now })
		},
		DNSDone: func(i httptrace.DNSDoneInfo) {
			at(func(now time.Time) {
				p.dnsDone, p.dnsErr = now, i.Err
				if len(i.Addrs) > 0 {
					p.dnsAddr = i.Addrs[0].String()
				}
			})
		},
		ConnectStart: func(_, addr string) {
			at(func(now time.Time) {
				if p.connStart.IsZero() {
					p.connStart = now
				}
				p.connAddr = addr
			})
		},
		ConnectDone: func(_, addr string, err error) {
			at(func(now time.Time) { p.connAddr, p.connEnd, p.connErr = addr, now, err })
		},
		TLSHandshakeStart: func() { at(func(now time.Time) { p.tlsStart = now }) },
		TLSHandshakeDone: func(_ tls.ConnectionState, err error) {
			at(func(now time.Time) { p.tlsEnd, p.tlsErr = now, err })
		},
		GotConn: func(i httptrace.GotConnInfo) {
			at(func(time.Time) { p.reused = i.Reused })
		},
		WroteRequest: func(i httptrace.WroteRequestInfo) {
			at(func(time.Time) { p.wrote = i.Err == nil })
		},
	}
}

// why says how far the request got before err, in one line for the log:
//
//	www.gstatic.com → 142.250.74.3 (0.0 s); connecting to 142.250.74.3:443: no answer within 4 s
//
// The address is the check host's, not anything of the user's.
func (p *probeTrace) why(err error, limit time.Duration) string {
	p.mu.Lock()
	defer p.mu.Unlock()
	timedOut := false
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		timedOut = true
	}
	noAnswer := "no answer"
	if timedOut {
		noAnswer = "no answer within " + strconv.FormatFloat(limit.Seconds(), 'f', -1, 64) + " s"
	}
	took := func(a, b time.Time) string { return fmt.Sprintf("%.1f s", b.Sub(a).Seconds()) }
	failed := func(e error) string { return "failed: " + shortErr(e.Error()) }
	var steps []string
	say := func(last string) string { return strings.Join(append(steps, last), "; ") }

	if !p.dnsStart.IsZero() {
		switch {
		case p.dnsDone.IsZero():
			return say("looking up " + p.host + ": " + noAnswer)
		case p.dnsErr != nil:
			return say("looking up " + p.host + " " + failed(p.dnsErr))
		default:
			steps = append(steps, fmt.Sprintf("%s → %s (%s)", p.host, p.dnsAddr, took(p.dnsStart, p.dnsDone)))
		}
	}
	where := p.connAddr
	if p.viaProxy {
		where = "the local proxy " + where
	}
	switch {
	case p.reused:
		steps = append(steps, "the open connection")
	case !p.connStart.IsZero() && p.connEnd.IsZero():
		return say("connecting to " + where + ": " + noAnswer)
	case p.connErr != nil:
		return say("connecting to " + where + " " + failed(p.connErr))
	case !p.connEnd.IsZero():
		steps = append(steps, fmt.Sprintf("connected to %s (%s)", where, took(p.connStart, p.connEnd)))
	}
	switch {
	case !p.tlsStart.IsZero() && p.tlsEnd.IsZero():
		return say("TLS handshake: " + noAnswer)
	case p.tlsErr != nil:
		return say("TLS handshake " + failed(p.tlsErr))
	case !p.tlsEnd.IsZero():
		steps = append(steps, fmt.Sprintf("TLS (%s)", took(p.tlsStart, p.tlsEnd)))
	}
	if p.wrote {
		if timedOut {
			return say("request sent: " + noAnswer)
		}
		return say("request sent: " + shortErr(err.Error()))
	}
	return say(shortErr(err.Error()))
}

// succeeded is the steps of a request that got its answer, ending in last.
func (p *probeTrace) succeeded(last string) string {
	p.mu.Lock()
	defer p.mu.Unlock()
	took := func(a, b time.Time) string { return fmt.Sprintf("%.2f s", b.Sub(a).Seconds()) }
	var steps []string
	if !p.dnsStart.IsZero() && !p.dnsDone.IsZero() {
		steps = append(steps, fmt.Sprintf("%s → %s (%s)", p.host, p.dnsAddr, took(p.dnsStart, p.dnsDone)))
	}
	where := p.connAddr
	if p.viaProxy {
		where = "the local proxy " + where
	}
	switch {
	case p.reused:
		steps = append(steps, "the open connection")
	case !p.connEnd.IsZero():
		steps = append(steps, fmt.Sprintf("connected to %s (%s)", where, took(p.connStart, p.connEnd)))
	}
	if !p.tlsEnd.IsZero() {
		steps = append(steps, fmt.Sprintf("TLS (%s)", took(p.tlsStart, p.tlsEnd)))
	}
	return strings.Join(append(steps, last), "; ")
}

func shortErr(s string) string {
	if idx := strings.LastIndex(s, ": "); idx >= 0 && idx < len(s)-2 {
		if tail := s[idx+2:]; len(tail) < 90 {
			return tail
		}
	}
	if len(s) > 90 {
		return s[:90]
	}
	return s
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}

// writeTempJSON serialises a generated engine config to a private file and
// returns its path. It lands in osutil.VolatileDir(), NOT the system temp dir:
// these files carry the proxy credentials, the Reality keys and the real server
// address, and on Linux os.CreateTemp("") means /tmp — a shared directory where
// the name is guessable by glob and the file outlives the session. 0600 is set
// explicitly rather than relying on the umask.
func writeTempJSON(data interface{}, prefix string) (string, error) {
	tmp, err := os.CreateTemp(osutil.VolatileDir(), prefix+"-*.json")
	if err != nil {
		return "", err
	}
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		os.Remove(tmp.Name())
		return "", err
	}
	enc := json.NewEncoder(tmp)
	enc.SetIndent("", "  ")
	if err = enc.Encode(data); err != nil {
		tmp.Close()
		os.Remove(tmp.Name())
		return "", err
	}
	tmp.Close()
	return tmp.Name(), nil
}

// ipv6ProbeURL answers only over IPv6 — it has no A record at all, so a request
// to it either goes out over v6 or fails to resolve. Cloudflare's, because it
// is the one such endpoint that is reliably up and returns nothing.
const ipv6ProbeURL = "https://ipv6.icanhazip.com"

// probeIPv6 asks whether IPv6 actually reaches the outside from here. Dialled
// with "tcp6" so it cannot quietly succeed over IPv4 and report the wrong
// answer. Used for a message, never to end a session.
func probeIPv6(cm *connManager) bool {
	cs := cm.snap()
	if cs.Status != ConnConnected {
		return false
	}
	d := &net.Dialer{Timeout: dialTimeout}
	tr := &http.Transport{
		Proxy: nil,
		DialContext: func(ctx context.Context, _, addr string) (net.Conn, error) {
			return d.DialContext(ctx, "tcp6", addr)
		},
		TLSHandshakeTimeout: warmupTimeout,
	}
	if cs.Mode == ModeProxy && cs.HTTPPort > 0 {
		// Through our own proxy: the engine decides the family at the exit, so
		// the dialler above would be answering about the wrong hop.
		hu, hp := proxyHttpCreds()
		tr = makeSharedTransport(cs.HTTPPort, hu, hp)
	}
	defer tr.CloseIdleConnections()
	client := &http.Client{Transport: tr, Timeout: 6 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	req, err := http.NewRequest("GET", ipv6ProbeURL, nil)
	if err != nil {
		return false
	}
	resp, err := client.Do(req)
	if err != nil {
		return false
	}
	io.Copy(io.Discard, io.LimitReader(resp.Body, 512)) //nolint:errcheck
	resp.Body.Close()
	return resp.StatusCode < 500
}
