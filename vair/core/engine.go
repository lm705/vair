package core

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"

	"vair/internal/enginecfg"

	"vair/internal/osutil"

	"vair/internal/netprobe"
)

// bootstrapDNSIP returns just the IP component of the bootstrap DNS
// setting. If the user wrote a full URL like "https://9.9.9.9/...",
// strip it back to the host so sing-box's "udp" server type can use
// it directly.
func bootstrapDNSIP() string {
	return enginecfg.PlainDNSAddress("bootstrap", currentBootstrapDNS(), defaultBootstrapDNS, ipv6Mode())
}

// ─────────────────────────── helpers ─────────────────────────────

// portsGiven are the ports findFreePort has given out, and when. Between its
// look and the engine's own listening nothing holds a port, and of the tests
// that start side by side two could get the same one: the second engine did not
// start, or its test went through the first one's server.
var portsGiven = struct {
	sync.Mutex
	at map[int]time.Time
}{at: map[int]time.Time{}}

// portGivenFor is longer than an engine takes to start.
const portGivenFor = 30 * time.Second

// findFreePort is a local TCP port nothing listens on and nobody else has been
// given lately.
func findFreePort() (int, error) {
	portsGiven.Lock()
	defer portsGiven.Unlock()
	for port, at := range portsGiven.at {
		if time.Since(at) > portGivenFor {
			delete(portsGiven.at, port)
		}
	}
	for range 100 {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			return 0, err
		}
		port := ln.Addr().(*net.TCPAddr).Port
		ln.Close()
		if _, given := portsGiven.at[port]; !given {
			portsGiven.at[port] = time.Now()
			return port, nil
		}
	}
	return 0, errors.New("every free port offered is taken by an engine that is starting")
}

func portFree(port int) bool {
	ln, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", port))
	if err != nil {
		return false
	}
	ln.Close()
	return true
}

// waitForPort waits until something listens on port, for at most limit and no
// longer than ctx, and reports whether it does.
func waitForPort(ctx context.Context, port int, limit time.Duration) bool {
	addr := fmt.Sprintf("127.0.0.1:%d", port)
	for deadline := time.Now().Add(limit); time.Now().Before(deadline); {
		if c, err := net.DialTimeout("tcp", addr, 200*time.Millisecond); err == nil {
			c.Close()
			return true
		}
		if !pause(ctx, 80*time.Millisecond) {
			return false
		}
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

// probeLiveTunnel asks the check address through the connection that is up: whether
// it answers, how fast, and when not, how far the last request got
// (netprobe.Trace.Why).
func probeLiveTunnel(ctx context.Context, cm *connManager) (bool, time.Duration, string) {
	return askLive(ctx, cm, question{})
}

// askLive is probeLiveTunnel with the terms of the question set: all but whom it is
// for.
func askLive(ctx context.Context, cm *connManager, q question) (bool, time.Duration, string) {
	cs := cm.snap()
	if cs.Status != ConnConnected || cs.Mode == ModeProxy && cs.HTTPPort <= 0 {
		return true, 0, ""
	}
	q.address = liveCheckURL(cm)
	if cs.Mode == ModeProxy {
		// The live proxy carries the user's HTTP-auth credentials (when enabled),
		// so the probe must authenticate to its own proxy or it 407s and the
		// candidate looks dead.
		hu, hp := proxyHttpCreds()
		q.viaProxy = true
		q.by = func() *http.Transport { return makeSharedTransport(cs.HTTPPort, hu, hp) } // keep-alive ON
	} else {
		// TUN: all system traffic routes through the tunnel, so a direct
		// request measures the live connection. Keep-alive ON so the first
		// request amortises the TLS handshake before the measured one.
		q.by = func() *http.Transport {
			return &http.Transport{
				Proxy:               nil,
				DisableKeepAlives:   false,
				ForceAttemptHTTP2:   true,
				MaxIdleConns:        2,
				TLSHandshakeTimeout: warmupTimeout,
				DialContext:         (&net.Dialer{Timeout: dialTimeout, KeepAlive: 30 * time.Second}).DialContext,
			}
		}
	}
	return askThrough(ctx, q)
}

// question is one check of a server: a request for address through what by
// makes, and a second one beside it, on a connection of its own, when the first
// has not been answered. One lost packet, one connection that hangs is no
// failure then, and a dead server is known after one wait instead of two.
type question struct {
	address  string
	by       func() *http.Transport
	viaProxy bool          // by leads to a local proxy
	once     bool          // whether it answers is enough: no second request for rtt
	within   time.Duration // for the first answer; 0: as long as the two requests may take
	hurry    time.Duration // the second is asked after so long, not askAgainAfter; 0: no hurry
	slow     func()        // called when the second is asked; may be nil
}

const (
	// For one request: long enough for a slow-but-alive hop.
	askTimeout = 4 * time.Second
	// The first is given this long before the second goes out. A server in use
	// answers in a fraction of it.
	askAgainAfter = 1500 * time.Millisecond
	// And after one that failed sooner — a refusal, a reset — this long.
	askAgainPause = 500 * time.Millisecond
)

// askThrough puts the question. rtt is the round trip of a request on the
// connection that the first answer came over: the network's, without the
// handshakes, matching what the manual ping reports.
func askThrough(ctx context.Context, q question) (ok bool, rtt time.Duration, why string) {
	within := q.within
	if within <= 0 {
		within = askAgainAfter + askTimeout + time.Second
	}
	first, stop := context.WithTimeout(ctx, within)
	defer stop() // the request nobody waits for any more
	type answer struct {
		client *http.Client
		ok     bool
		why    string
	}
	answers := make(chan answer, 2)
	asked, open := 0, 0
	var used []*http.Transport
	defer func() {
		for _, tr := range used {
			tr.CloseIdleConnections()
		}
	}()
	ask := func() {
		asked++
		open++
		tr := q.by()
		used = append(used, tr)
		client := &http.Client{
			Transport:     tr,
			Timeout:       askTimeout,
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		}
		go func() {
			ok, _, why := q.request(first, client)
			answers <- answer{client, ok, why}
		}()
	}
	ask()
	after, pause := askAgainAfter, askAgainPause
	if q.hurry > 0 {
		after, pause = q.hurry, q.hurry/10
	}
	again := time.NewTimer(after)
	defer again.Stop()
	for {
		select {
		case <-again.C:
			if q.slow != nil {
				q.slow()
			}
			ask()
		case a := <-answers:
			open--
			if a.ok {
				if q.once {
					return true, 0, ""
				}
				// With one retry, so that a single transient blip (a reset, a
				// momentary loss) isn't counted as a failure.
				for range 2 {
					if ok, rtt, why = q.request(ctx, a.client); ok {
						return true, rtt, ""
					}
				}
				return false, 0, why
			}
			why = a.why
			if first.Err() != nil || asked == 2 && open == 0 {
				return false, 0, why
			}
			if asked == 1 {
				again.Reset(pause)
			}
		}
	}
}

// request asks once. Anything but a server error is an answer.
func (q question) request(ctx context.Context, client *http.Client) (ok bool, rtt time.Duration, why string) {
	req, err := http.NewRequestWithContext(ctx, "GET", q.address, nil)
	if err != nil {
		return false, 0, netprobe.Short(err.Error())
	}
	pt := &netprobe.Trace{ViaProxy: q.viaProxy}
	req = req.WithContext(httptrace.WithClientTrace(req.Context(), pt.ClientTrace()))
	start := time.Now()
	resp, err := client.Do(req)
	if err != nil {
		return false, 0, pt.Why(err, time.Since(start).Round(100*time.Millisecond))
	}
	rtt = max(time.Since(start), time.Millisecond)       // 0 is "not measured"
	io.Copy(io.Discard, io.LimitReader(resp.Body, 4096)) //nolint:errcheck
	resp.Body.Close()
	if resp.StatusCode >= 500 {
		return false, 0, fmt.Sprintf("the check address answered HTTP %d", resp.StatusCode)
	}
	return true, rtt, ""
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
