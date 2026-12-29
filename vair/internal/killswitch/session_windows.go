package killswitch

import (
	"errors"
	"fmt"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"vair/helper/wfp"

	"vair/internal/tunclient"
)

// The tunnel's own block: the kill-switch's filters, held for the length of one
// TUN session and no longer.
//
// sing-box's strict_route is not a kill-switch on Windows. Its filters let the
// engine and the TUN adapter through and stop DNS on port 53 everywhere else —
// and that is all. Everything else is kept in the tunnel by the routing table
// alone, and the routing table is only asked about packets nobody pinned: a
// program that binds to the physical adapter's address is sent out of that
// adapter, around the tunnel, with the machine's real address. WebRTC gathers
// candidates from every interface that way; games, downloaders and anything
// with an "interface" option do it on purpose. The leak check found exactly
// this in the test VM — TUN, kill-switch on, nothing else — and a ping bound to
// the physical address came back.
//
// So with the kill-switch on, the block goes up with the tunnel: the same
// policy as the persistent block, in a dynamic WFP session of this process.
// Dynamic hands the clean-up to the filtering engine — the filters go when the
// session is closed, or, if this process dies, when the process does. The
// promise is the setting's: nothing outside the tunnel while there is a tunnel,
// including the seconds of a switch from one tunnel to the next, which is why a
// teardown hands the block over instead of dropping it. Keeping the machine
// shut once the tunnels have stopped coming is the other setting's job, with
// filters of its own at fixed keys; these take whatever keys the engine gives
// them, so the two never meet.

// svcProxyBlock says the proxy kill-switch's block stands in the helper
// service, held by the control connection. proxyBlock is held while that
// changes, and lan is what the block was put up with.
var (
	svcProxyBlock atomic.Bool
	proxyBlock    struct {
		sync.Mutex
		lan bool
	}
)

func init() { tunclient.ControlLost = keepProxyBlock }

var session struct {
	sync.Mutex
	close func() // closes the session that holds the filters; nil when none
	gen   uint64 // bumped whenever close changes hands, so a stale timer knows
	grace interface{ Stop() bool }
}

// handoverGrace is how long a block handed over by a teardown waits for
// the next TUN session. A switch — the engine killed, the next one started,
// the tunnel checked — takes a few seconds; an AUTO sweep renews it at every
// candidate. Long enough for both, short enough that a switch which leads
// nowhere does not leave the machine offline for more than a moment past it.
const handoverGrace = 20 * time.Second

// EngageTunnel puts the block up for the TUN session that has just come up on
// iface. An error is not fatal, like the persistent block's: a tunnel without it is
// the tunnel strict_route alone gave, and the caller tells the user what it lacks.
func EngageTunnel(iface string, p Policy) error {
	if tunclient.Installed() {
		return helperEngage(p)
	}
	if err := engageSession(iface, p); err != nil {
		Logf("error", "kill-switch: the tunnel's block could not be put up — %v. Programs that bind to the physical adapter can go around the tunnel", err)
		// The one from before the engine (EngageStart) lets no tunnel through, and
		// nothing would replace it now. With no adapter there is no tunnel yet, and
		// it stands for the grace.
		if errors.Is(err, errNoAdapter) {
			HandOver()
		} else {
			ReleaseSession()
		}
		return err
	}
	Logf("info", "kill-switch: nothing leaves outside the tunnel while it is up — filters of our own, gone with the tunnel")
	return nil
}

// ProxyBlockIsSessions: the proxy kill-switch's block is a session block here
// (EngageProxy), not the persistent set.
const ProxyBlockIsSessions = true

// EngageProxy puts the proxy kill-switch's block up as the
// session's own: the tunnel's policy with no tunnel to let through — the engine
// and this program, loopback (the proxy itself), DHCP and, unless blocked, the
// local network. Handed over and let go exactly like the tunnel's.
func EngageProxy(p Policy) (bool, error) {
	if tunclient.Installed() {
		proxyBlock.Lock()
		defer proxyBlock.Unlock()
		h, err := tunclient.Control()
		if err == nil {
			err = h.SetSessionBlock(true, p.LAN, false)
		}
		if err != nil {
			return true, fmt.Errorf("the block could not be put up — %w", err)
		}
		proxyBlock.lan = p.LAN
		svcProxyBlock.Store(true)
		Logf("info", "kill-switch (proxy): nothing leaves outside the proxy while the session is up — held by the Vair helper service")
		return true, nil
	}
	if err := engageSession("", p); err != nil {
		return true, fmt.Errorf("the block could not be put up — %w", err)
	}
	Logf("info", "kill-switch (proxy): nothing leaves outside the proxy while the session is up — filters of our own, gone with the session")
	return true, nil
}

// BlockIPv6 keeps IPv6 from leaving around the tunnel on iface ("IPv6:
// Blocked"), with the kill-switch or without it, until the function it returns is
// called; the service does the same for its tunnel. Not one of the blocks this
// package shows and releases: no setting of the kill-switch lets IPv6 out.
func BlockIPv6(iface string, p Policy) (end func(), err error) {
	o, err := blockOptions(iface, p)
	if err == nil {
		o.OnlyIPv6 = true
		for _, s := range p.Servers {
			if a, err := netip.ParseAddr(s); err == nil {
				o.Servers = append(o.Servers, a)
			}
		}
		if end, err = machine.Open(o); err == nil {
			return end, nil
		}
	}
	Logf("error", "IPv6 could not be blocked outside the tunnel — %v. Programs that bind to the physical adapter can use it", err)
	return func() {}, err
}

// engageSession puts the block for the session on iface up — iface ""
// for a proxy session, which has no tunnel — replacing the one standing, if
// any, in a single step.
func engageSession(iface string, p Policy) error {
	o, err := blockOptions(iface, p)
	if err != nil {
		return err
	}
	o.V6Around = iface != "" && p.V6Around
	return replaceSession(o)
}

// EngageStart puts the kill-switch's block up before the local engine of
// a TUN session starts (the service does the same for its engine: see the
// helper's startTUN).
//
// The tunnel's own block names the adapter, and the adapter appears only once
// the engine runs — but by then the engine has reached the server and the
// routes have changed, and whatever programs sent in those seconds went out on
// the ordinary connection. A capture showed exactly that: connections opened
// before the connect still sending through the physical adapter for about two
// seconds after the first packet to the server. So the block goes up first,
// with no tunnel to let through yet — the engines and this program, loopback,
// DHCP and, unless blocked, the local network — and the tunnel's replaces it
// in one step when the adapter is there. Windows authorises a flow it has
// already let through again when the filters change, so a connection opened
// before the connect is held from its next packet on.
//
// It returns what undoes it if the start fails before the tunnel's block takes
// over: a block that stood before this start (a switch) is handed over again,
// as the teardown left it; one this start put up comes down, as there was none.
func EngageStart(p Policy) (undo func()) {
	if tunclient.Installed() {
		return func() {}
	}
	session.Lock()
	had := session.close != nil
	session.Unlock()
	o, err := blockOptions("", p)
	if err == nil {
		o.Starting, o.V6Around = true, p.V6Around
		err = replaceSession(o)
	}
	if err != nil {
		Logf("warn", "kill-switch: the block could not be put up before the engine starts — %v. It goes up with the tunnel", err)
	}
	if had {
		return HandOver
	}
	if err != nil {
		return func() {}
	}
	return ReleaseSession
}

// replaceSession puts a block built from o up and takes the standing one,
// if any, down after it.
func replaceSession(o wfp.BlockOptions) error {
	closeFn, err := machine.Open(o)
	if err != nil {
		return err
	}
	session.Lock()
	prev := session.close
	session.close = closeFn
	session.gen++
	stopTunnelGraceLocked()
	session.Unlock()
	// Only now the old one, if a session somehow left it: two blocks for a
	// moment is traffic stopped, a gap between them is not.
	if prev != nil {
		prev()
	}
	return nil
}

// ReleaseSession takes it down now: the user's disconnect, or a session
// that is not a tunnel taking over.
func ReleaseSession() {
	if tunclient.Installed() {
		helperRelease()
		endServiceProxyBlock(false)
		return
	}
	session.Lock()
	c := session.close
	session.close = nil
	session.gen++
	stopTunnelGraceLocked()
	session.Unlock()
	if c != nil {
		c()
	}
}

// endServiceProxyBlock takes the proxy session's block down in the service, or
// hands it to the next session, and reports whether the service did. A block it
// did not take down — it refused, or it is not there to ask — is still
// standing, and goes on being shown and released.
func endServiceProxyBlock(handOver bool) bool {
	proxyBlock.Lock()
	defer proxyBlock.Unlock()
	if !svcProxyBlock.Load() {
		return false
	}
	h, err := tunclient.Control()
	if err == nil {
		err = h.SetSessionBlock(false, false, handOver)
	}
	if err != nil {
		Logf("warn", "kill-switch (proxy): could not take the block down: %v", err)
		return false
	}
	svcProxyBlock.Store(false)
	return true
}

// keepProxyBlock is told that the service went away. Its block stands on, but
// the service that comes back takes it for one whose session ended and lets it
// go after the grace, with the proxy session still up. So it is asked for again,
// until the service answers or the session ends.
func keepProxyBlock() {
	for ; ; time.Sleep(askEvery) {
		done, err := askProxyBlockAgain()
		if done {
			return
		}
		if err == nil {
			Logf("warn", "kill-switch (proxy): the Vair helper service was restarted; the block is held again")
			return
		}
	}
}

func askProxyBlockAgain() (over bool, err error) {
	proxyBlock.Lock()
	defer proxyBlock.Unlock()
	if !svcProxyBlock.Load() {
		return true, nil
	}
	h, err := tunclient.Control()
	if err != nil {
		return false, err
	}
	return false, h.SetSessionBlock(true, proxyBlock.lan, false)
}

// HandOver keeps the block standing past the end of its session,
// for the next one to take over, and takes it down if none has by the end of
// the grace period. Every teardown renews the period, so a string of
// candidates keeps it up for as long as they keep coming.
func HandOver() {
	if tunclient.Installed() {
		// The tunnel's block was handed over by the stop itself
		// (StopForHandover); the proxy's is the control connection's to hand.
		if endServiceProxyBlock(true) {
			NoteKept()
		}
		return
	}
	session.Lock()
	defer session.Unlock()
	if session.close == nil {
		return
	}
	stopTunnelGraceLocked()
	gen := session.gen
	session.grace = machine.After(handoverGrace, func() {
		session.Lock()
		if session.gen != gen || session.close == nil {
			session.Unlock()
			return
		}
		c := session.close
		session.close = nil
		session.gen++
		session.grace = nil
		session.Unlock()
		c()
		Logf("info", "kill-switch: no tunnel came back within %s — the tunnel's block is down, this machine is on its ordinary connection", handoverGrace)
	})
}

func stopTunnelGraceLocked() {
	if session.grace != nil {
		session.grace.Stop()
		session.grace = nil
	}
}

// SessionHeld reports whether the tunnel's block is standing.
func SessionHeld() bool {
	if tunclient.Installed() {
		return helperHeld() || svcProxyBlock.Load() || keptRecently()
	}
	session.Lock()
	defer session.Unlock()
	return session.close != nil
}
