package core

import (
	"io"
	"net/http"
	"net/http/httptrace"
	"os/exec"
	"sync/atomic"
	"time"
	"vair/internal/enginecfg"
	"vair/internal/leakcheck"
	"vair/internal/netprobe"
)

// Whether anything goes through a session that has just come up.

// verifyTUNCarriesTraffic checks that the tunnel just brought up actually
// passes something, and ends the session with a readable error when it does
// not.
//
// "Connected" in TUN mode used to mean "sing-box did not crash in the first few
// seconds" — nothing looked at the interface, the routes, or a single packet.
// A tunnel whose routes never installed (another VPN adapter with a better
// metric, auto_route refused, the adapter removed underneath it) reads exactly
// like a working one, and the user finds out from a website showing their own
// address.
//
// One request, through the same probe AUTO uses, with the warm-up and the one
// retry it does: about a second on a good link, and up to eight on a dead one —
// which is time spent telling the truth instead of a session that was never
// going to carry anything.
func verifyTUNCarriesTraffic(cm *connManager, cmd *exec.Cmd, entry *ConfigEntry, connTab string) bool {
	return verifyCarriesTraffic(cm, cmd, entry, connTab, ModeTUN)
}

// verifyProxyCarriesTraffic is the same check for a proxy session.
//
// It was TUN-only, and the asymmetry showed: a server that accepts the
// connection and answers nothing — a dead node still listening, an account out
// of quota, a blocked route — left the proxy "connected", the listener up, and
// every request through it hanging. The user's evidence was a browser that
// never loaded, against a program that said everything was fine.
//
// The engine is not lying in that case and neither is the port: the only thing
// that knows is a request, which is what this makes. It costs the same second
// on a working link that TUN has been paying since 2.6.0.
func verifyProxyCarriesTraffic(cm *connManager, cmd *exec.Cmd, entry *ConfigEntry, connTab string) bool {
	return verifyCarriesTraffic(cm, cmd, entry, connTab, ModeProxy)
}

func verifyCarriesTraffic(cm *connManager, cmd *exec.Cmd, entry *ConfigEntry, connTab string, mode ConnMode) bool {
	// A new session has no verdict yet. Without this the panel went on showing
	// the last session's — "does not apply" from a proxy session over a TUN one —
	// until this session's check came in. A new run, so that a check of the
	// last session still probing cannot write over it either.
	setLeakResultOf(newLeakRun(), leakcheck.Result{Verdict: leakcheck.NotRun})
	cause := causeUnknown
	// TUN: no question to the tunnel before the system sends anything into it
	// (tunroute.go). A route that ends up somewhere else fails the session
	// without a probe: a request that got through then would have gone past the
	// tunnel, and passing the session on it would be passing a leak.
	if mode == ModeTUN {
		cm.mu.Lock()
		iface := cm.state.TUNIface
		cm.mu.Unlock()
		if v, _ := waitTunnelRoutes(cm, cmd, iface); v == routeElsewhere {
			cause = causeRoutedElsewhere
		}
	}
	kind := "tunnel check"
	if mode == ModeProxy {
		kind = "proxy check"
	}
	// Twice, with a pause first — the same shape auto-connect uses. Routes are
	// installed a moment after the engine says it is up, and a single failed
	// request is a thin reason to throw a session away.
	for attempt := 0; attempt < 2 && cause == causeUnknown; attempt++ {
		// TUN waits before the first try: auto_route installs the routes a moment
		// after the engine reports itself up, and probing into that gap fails a
		// tunnel that was about to work. A proxy has no routes to wait for — the
		// port is already accepting — so its first request goes straight out and
		// an ordinary connect stays as quick as it was.
		if mode == ModeTUN || attempt > 0 {
			time.Sleep(800 * time.Millisecond)
		}
		if !sessionStillOurs(cm, cmd) {
			return true // torn down or replaced while we were probing
		}
		alive, _, why := probeLiveTunnelWhy(cm)
		if alive {
			cm.mu.Lock()
			if cm.state.Status == ConnConnected && cm.cmd == cmd {
				cm.state.Checking = false
			}
			cm.mu.Unlock()
			state.broadcast(SSEEvent{Type: "conn_update", Payload: cm.snap()})
			if mode == ModeTUN {
				go noteIPv6Reachability(cm, cmd)
			}
			go runLeakCheckAfterConnect(cm, cmd, mode)
			// What the program put off until there was a tunnel to carry it.
			afterSessionUp()
			return true
		}
		// Where the request stopped: a name that never resolved, a connection
		// that never completed, a handshake nobody answered. Each points at a
		// different culprit, and "no traffic" alone points at none.
		if why != "" {
			vlog("info", "%s %d/2 failed: %s", kind, attempt+1, why)
		}
	}
	if !sessionStillOurs(cm, cmd) {
		return true
	}
	warn := "tunnel came up but carries no traffic — check for another VPN adapter or a route conflict"
	if mode == ModeProxy {
		warn = "the proxy came up but carries no traffic — the server accepts connections and answers nothing"
	}
	switch {
	case cause == causeRoutedElsewhere:
		warn = "tunnel came up but the system does not send traffic into it"
	case mode == ModeTUN:
		// A hybrid session can still ask the server without the tunnel, and the
		// answer splits the failure in two: the far end, or this computer.
		switch answered, asked := serverAnswersAround(cm); {
		case answered:
			cause = causeThisComputer
			warn = "tunnel came up but carries no traffic, while the server answers through xray — something on this computer keeps programs' connections out of the tunnel (antivirus, firewall, DNS filter, another VPN)"
		case asked:
			warn = "tunnel came up but carries no traffic, and the server does not answer through xray either — the server or the way to it is at fault"
		}
	}
	blocked := PersistentKillSwitchHeld()
	if blocked || cause != causeUnknown {
		// Do not let AUTO charge this to the server. With our own block standing,
		// a probe that gets nowhere proves nothing about the far end — the packet
		// may never have left this machine, and the allow list, not the config,
		// is the suspect. Marking the row failed there drives a good server down
		// the ranking over a fault on this side of the wire. The same goes for a
		// route that leads elsewhere, and for a server that answered around the
		// tunnel.
		noteFailureWasOurs()
	}
	// The message counts the session's own block too (trafficHeldNow); the
	// charge above stays with the persistent set, which can stop the probe.
	cm.mu.Lock()
	isChain := len(cm.state.Chain) > 1
	cm.mu.Unlock()
	msg := noTrafficMessageWith(mode, trafficHeldNow(), isChain, cause)
	vlog("warning", "%s", warn)
	noteSessionEndReason("came up but carried no traffic")
	// The system proxy stays pointed at the local port while AUTO still has
	// candidates to try, and comes off when it does not.
	//
	// Removing it here unconditionally was a hole of its own: between one failed
	// candidate and the next, applications that honour the setting went out
	// directly with the machine's own address. Left in place, they get a refused
	// connection instead — the same fail-closed second an ordinary switch has —
	// and autoConnectFromPool clears it for good once every candidate is spent.
	keepProxy := mode == ModeProxy && autoSweepInFlight.Load()
	stopConnectionLocked(cm, keepProxy, mode == ModeTUN)
	setConnError(cm, entry, msg, connTab)
	return false
}

// failedOnOurOwnBlock carries one bit from a failed attempt to the AUTO loop
// that has to decide whether the config deserves the blame for it.
//
// It is set only by failures we can see are ours, read once by the attempt that
// follows, and cleared before every attempt — so a note left by one candidate
// can never excuse the next.
var failedOnOurOwnBlock atomic.Bool

func noteFailureWasOurs()  { failedOnOurOwnBlock.Store(true) }
func clearFailureBlame()   { failedOnOurOwnBlock.Store(false) }
func failureWasOurs() bool { return failedOnOurOwnBlock.Load() }

// noTrafficMessage is what the row says when a session came up and carried
// nothing.
//
// When the kill-switch is holding, that is the more urgent half of the news:
// the machine is not back on its ordinary connection, it is stopped, and
// nothing will load until the user disconnects. Saying only "no traffic goes
// through it" would leave them looking for a network fault that is the
// program's own doing.
func noTrafficMessage(mode ConnMode, blocked bool) string {
	return noTrafficMessageFor(mode, blocked, false)
}

// noTrafficMessageFor is noTrafficMessage for a session that may be a chain. A
// chain that carries nothing has a hop that does not answer, and the check
// cannot tell which; the message says where to look instead of naming the
// mode.
func noTrafficMessageFor(mode ConnMode, blocked, chain bool) string {
	return noTrafficMessageWith(mode, blocked, chain, causeUnknown)
}

// noTrafficCause is what the check could tell about a session that carried
// nothing, beyond the fact.
type noTrafficCause int

const (
	causeUnknown noTrafficCause = iota
	// The system sends ordinary traffic through another adapter: nothing
	// reaches the tunnel, whatever the server does (waitTunnelRoutes).
	causeRoutedElsewhere
	// The server answers through the session's own xray, but the check through
	// the tunnel gets nothing: the fault is between the programs on this
	// computer and the tunnel, not at the far end (serverAnswersAround).
	causeThisComputer
)

// noTrafficMessageWith is noTrafficMessageFor with what the check found out.
// A cause, when there is one, replaces the plain "no traffic": it points away
// from the server, which is where a user looks first — and AUTO with them.
func noTrafficMessageWith(mode ConnMode, blocked, chain bool, cause noTrafficCause) string {
	what := "the tunnel started but no traffic goes through it"
	if mode == ModeProxy {
		what = "the proxy started but no traffic goes through it"
	}
	if chain {
		what = "the chain started but no traffic goes through it — test its configs one by one to find the one that does not answer"
	}
	switch cause {
	case causeRoutedElsewhere:
		what = "the tunnel started, but Windows sends traffic past it — another VPN or a network program holds the routes"
	case causeThisComputer:
		what = "the server answers, but programs' traffic does not get through the tunnel — an antivirus, a firewall, a DNS filter or another VPN on this computer may be in the way"
	}
	if blocked && blockWillLapse() {
		return what + " — traffic stays blocked for 20 s (kill-switch), then the normal connection returns"
	}
	if blocked {
		return what + " — traffic stays blocked (kill-switch); disconnect to release it"
	}
	return what
}

// serverAnswersAround asks for the check address through the hybrid session's
// own xray — the hop sing-box hands the tunnel's traffic to — instead of
// through the tunnel. asked is false when there is no such hop (a session
// sing-box runs alone).
//
// It tells apart two failures that look the same from outside. A server that
// does not answer here is down or cut off, and the session deserves its error.
// One that does answer has a working way out — the xray's own connection to it
// even goes through the tunnel's adapter — and what the tunnel check could not
// reach is the tunnel itself: something on this computer stops programs'
// connections or their name lookups before sing-box sees them.
func serverAnswersAround(cm *connManager) (answered, asked bool) {
	cm.mu.Lock()
	port := cm.hopHTTPPort
	cm.mu.Unlock()
	if port <= 0 {
		return false, false
	}
	tr := makeSharedTransport(port, proxyAuthUser, proxyAuthPass)
	defer tr.CloseIdleConnections()
	client := &http.Client{
		Transport:     tr,
		Timeout:       5 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	req, err := http.NewRequest("GET", liveCheckURL(cm), nil)
	if err != nil {
		return false, false
	}
	pt := &netprobe.Trace{ViaProxy: true}
	req = req.WithContext(httptrace.WithClientTrace(req.Context(), pt.ClientTrace()))
	resp, err := client.Do(req)
	if err != nil {
		vlog("info", "the check through xray, around the tunnel, failed: %s", pt.Why(err, client.Timeout))
		return false, true
	}
	io.Copy(io.Discard, io.LimitReader(resp.Body, 4096)) //nolint:errcheck
	resp.Body.Close()
	if resp.StatusCode >= 500 {
		vlog("info", "the check through xray, around the tunnel: HTTP %d", resp.StatusCode)
		return false, true
	}
	vlog("info", "the check through xray, around the tunnel, got an answer (HTTP %d)", resp.StatusCode)
	return true, true
}

// noteIPv6Reachability says once, in the log, whether the server actually
// carries the IPv6 the user asked it to carry.
//
// Nothing can be known about this before connecting: an AAAA record on the
// server's own address says how we reach IT, not what it can reach. So the
// question is asked afterwards, and only when the answer would matter — the
// mode where v6 is supposed to go through. A failure is not an error: IPv4
// works, the session is fine, and only sites that exist solely over IPv6 are
// affected. But it is said out loud, because a silently half-working setting is
// the thing this whole area was fixed for.
func noteIPv6Reachability(cm *connManager, cmd *exec.Cmd) {
	if ipv6Mode() != enginecfg.IPv6Tunnel {
		return
	}
	if !sessionStillOurs(cm, cmd) {
		return
	}
	if probeIPv6(cm) {
		vlog("info", "IPv6 goes through this server")
		return
	}
	vlog("warning", "this server does not carry IPv6 — sites reachable only over IPv6 will not open (IPv4 is unaffected)")
}
