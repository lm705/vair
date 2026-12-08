package core

import (
	"net/netip"
	"sort"
	"strings"
	"sync"
	"time"

	"vair/helper/api"
)

// The bypass for the VPN servers' own handshake (3.0.0): which servers the
// engine's first profile applies to, and keeping that list current.
//
// A server becomes a target when this program is about to dial it — a
// connection, a PING or SPEED test, an AUTO sweep — after its name has been
// resolved the way those resolve it (preResolveHost: the bootstrap resolver,
// not the system's). Only a server whose handshake is TLS: VLESS and Trojan
// over TLS or REALITY, VMess over TLS, an HTTPS proxy, a raw configuration
// that says TLS or REALITY. Its address, port and the server name the
// handshake carries go to the helper (see helper/zapret/vpn.go).
//
// The list outlives a connection, like the servers kept out of interception:
// switching back to a server tested a minute ago then costs nothing. When it
// grows while the engine runs, the engine is handed the new list — it re-reads
// its files without a restart — or, when the list needs a port or a kind of
// server it was not started with, it is started again. Whoever is about to dial
// waits, a little, for that: a handshake sent before the engine knows its server
// goes out unchanged.

// vpnTargetsMax bounds the list: the most recently used are kept.
const vpnTargetsMax = 2048

// vpnApplyDebounce gathers the targets of a PING ALL's parallel tests into one
// change of the engine's lists.
const vpnApplyDebounce = 150 * time.Millisecond

var dpiVPN = struct {
	sync.Mutex
	used    map[api.DPIVPNTarget]uint64 // target → when it was last dialled, as a count
	seq     uint64                      // the count
	ips     map[string]int              // address → how many targets have it
	gen     uint64                      // bumped when a target is added
	applied uint64                      // the gen the engine has
	done    chan struct{}               // closed when an apply finishes
	kick    chan struct{}
	started bool
}{used: map[api.DPIVPNTarget]uint64{}, ips: map[string]int{}, done: make(chan struct{}), kick: make(chan struct{}, 1)}

// vpnTargetOf is the target a node's handshake would be, once preResolveHost
// has put an address in place of its name; false when it has no TLS handshake
// or no address.
func vpnTargetOf(n *Node) (api.DPIVPNTarget, bool) {
	if n == nil {
		return api.DPIVPNTarget{}, false
	}
	var host, sni, security string
	port := n.Port
	switch n.Kind {
	case KindVLESS:
		if n.Vless == nil {
			return api.DPIVPNTarget{}, false
		}
		host, sni, security, port = n.Vless.Host, n.Vless.SNI, n.Vless.Security, n.Vless.Port
	case KindTrojan:
		if n.Trojan == nil {
			return api.DPIVPNTarget{}, false
		}
		host, sni, security, port = n.Trojan.Host, n.Trojan.SNI, n.Trojan.Security, n.Trojan.Port
		if security == "" {
			security = "tls" // Trojan is TLS unless it says otherwise
		}
	case KindVMess:
		if n.Vmess == nil {
			return api.DPIVPNTarget{}, false
		}
		host, sni, security, port = n.Vmess.Host, n.Vmess.SNI, n.Vmess.Security, n.Vmess.Port
	case KindHTTP:
		if n.Proxy == nil || !n.Proxy.TLS {
			return api.DPIVPNTarget{}, false
		}
		host, sni, security, port = n.Proxy.Host, n.Proxy.SNI, "tls", n.Proxy.Port
	case KindAnyTLS:
		// One TLS connection over TCP, like the others here.
		if n.AnyTLS == nil {
			return api.DPIVPNTarget{}, false
		}
		host, sni, security, port = n.AnyTLS.Host, n.AnyTLS.SNI, "tls", n.AnyTLS.Port
	case KindJSON:
		if n.JSON == nil {
			return api.DPIVPNTarget{}, false
		}
		// A raw configuration names its server name deep in its own JSON; it is
		// matched by its address alone.
		host, security, port = n.JSON.Host, n.JSON.Security, n.JSON.Port
	default:
		return api.DPIVPNTarget{}, false
	}
	switch strings.ToLower(security) {
	case "tls", "reality", "xtls":
	default:
		return api.DPIVPNTarget{}, false
	}
	ip, err := netip.ParseAddr(strings.TrimSpace(host))
	if err != nil || port < 1 || port > 65535 {
		return api.DPIVPNTarget{}, false
	}
	t := api.DPIVPNTarget{IP: ip.Unmap().String(), Port: port}
	if s := strings.ToLower(strings.TrimSpace(sni)); s != "" {
		if _, err := netip.ParseAddr(s); err != nil {
			t.SNI = s
		}
	}
	return t, true
}

// noteVPNTargets records targets as used now. fresh is true when one was not
// on the list.
func noteVPNTargets(ts ...api.DPIVPNTarget) (fresh bool) {
	dpiVPN.Lock()
	defer dpiVPN.Unlock()
	for _, t := range ts {
		if _, ok := dpiVPN.used[t]; !ok {
			fresh = true
			dpiVPN.ips[t.IP]++
		}
		dpiVPN.seq++
		dpiVPN.used[t] = dpiVPN.seq
	}
	if fresh {
		dpiVPN.gen++
		trimVPNTargetsLocked()
	}
	return fresh
}

// trimVPNTargetsLocked drops the least recently used past the bound.
func trimVPNTargetsLocked() {
	if len(dpiVPN.used) <= vpnTargetsMax {
		return
	}
	type tu struct {
		t api.DPIVPNTarget
		u uint64
	}
	all := make([]tu, 0, len(dpiVPN.used))
	for t, u := range dpiVPN.used {
		all = append(all, tu{t, u})
	}
	sort.Slice(all, func(i, j int) bool { return all[i].u < all[j].u })
	for _, x := range all[:len(all)-vpnTargetsMax] {
		delete(dpiVPN.used, x.t)
		if dpiVPN.ips[x.t.IP]--; dpiVPN.ips[x.t.IP] <= 0 {
			delete(dpiVPN.ips, x.t.IP)
		}
	}
}

// vpnTargetIP reports whether an address is one of the targets.
func vpnTargetIP(ip string) bool {
	dpiVPN.Lock()
	defer dpiVPN.Unlock()
	return dpiVPN.ips[ip] > 0
}

// vpnTargetList is the list as the helper takes it, most recently used first.
func vpnTargetList() []api.DPIVPNTarget {
	dpiVPN.Lock()
	defer dpiVPN.Unlock()
	return vpnTargetListLocked()
}

func vpnTargetListLocked() []api.DPIVPNTarget {
	out := make([]api.DPIVPNTarget, 0, len(dpiVPN.used))
	for t := range dpiVPN.used {
		out = append(out, t)
	}
	sort.Slice(out, func(i, j int) bool { return dpiVPN.used[out[i]] > dpiVPN.used[out[j]] })
	if len(out) > api.MaxVPNTargets {
		out = out[:api.MaxVPNTargets]
	}
	return out
}

// reconcileVPNStrategy keeps the chosen strategy if the sets still offer it,
// else the first they offer; "" when they offer none.
func reconcileVPNStrategy(id string, m api.DPIManifest) string {
	for _, v := range m.VPN {
		if v.ID == id {
			return id
		}
	}
	if len(m.VPN) > 0 {
		return m.VPN[0].ID
	}
	return ""
}

// planVPNRequest is the VPN half of a start: nil when the switch is off, the
// sets offer no strategy, or no server is known. With none known yet, the
// servers of the open tab are looked up first — the user has just asked for
// the bypass, and these are the servers they are about to use.
func planVPNRequest(m api.DPIManifest) *api.DPIVPN {
	on, strategy := dpiVPNSelection()
	if vpnOverride.set { // a pass of the strategy picker (dpi_vpn_pick.go)
		on, strategy = vpnOverride.strategy != "", vpnOverride.strategy
	}
	if !on {
		return nil
	}
	strategy = reconcileVPNStrategy(strategy, m)
	if strategy == "" {
		vlog("warning", "DPI bypass: the installed sets have no strategy for the VPN servers — the bypass runs for the sites only")
		return nil
	}
	if len(vpnTargetList()) == 0 {
		seedVPNTargets(activeTabID())
	}
	ts := vpnTargetList()
	if len(ts) == 0 {
		return nil
	}
	dpiVPN.Lock()
	gen := dpiVPN.gen
	dpiVPN.Unlock()
	markVPNApplied(gen)
	return &api.DPIVPN{Strategy: strategy, Targets: ts}
}

// seedVPNTargets looks up the servers of a tab and records the ones with a TLS
// handshake — with a bound on how many and how long, since a start waits on it.
func seedVPNTargets(tabID string) {
	entries := loadTestEntries(tabID, nil)
	if len(entries) > 512 {
		entries = entries[:512]
	}
	collectVPNTargets(entries, 10*time.Second)
}

// collectVPNTargets resolves the entries' servers, in parallel, and records
// those with a TLS handshake. Returns whether one was new.
func collectVPNTargets(entries []*ConfigEntry, budget time.Duration) bool {
	if len(entries) == 0 {
		return false
	}
	deadline := time.Now().Add(budget)
	sem := make(chan struct{}, 16)
	var mu sync.Mutex
	var found []api.DPIVPNTarget
	var wg sync.WaitGroup
	for _, e := range entries {
		if time.Now().After(deadline) {
			break
		}
		e.mu.Lock()
		raw := e.Raw
		e.mu.Unlock()
		sem <- struct{}{}
		wg.Add(1)
		go func(raw string) {
			defer wg.Done()
			defer func() { <-sem }()
			n, err := parseNode(raw)
			if err != nil || nodeUnsupportedReason(n) != "" {
				return
			}
			if t, ok := vpnTargetOf(n); ok { // an address already: no lookup
				mu.Lock()
				found = append(found, t)
				mu.Unlock()
				return
			}
			if _, maybe := vpnTargetBeforeResolve(n); !maybe {
				return
			}
			if preResolveHost(n) != nil {
				return
			}
			if t, ok := vpnTargetOf(n); ok {
				mu.Lock()
				found = append(found, t)
				mu.Unlock()
			}
		}(raw)
	}
	wg.Wait()
	return noteVPNTargets(found...)
}

// vpnTargetBeforeResolve says whether a node would be a target once its name is
// resolved — so a lookup is made only for a server the bypass would take.
func vpnTargetBeforeResolve(n *Node) (api.DPIVPNTarget, bool) {
	c := *n
	switch n.Kind {
	case KindVLESS:
		if n.Vless == nil {
			return api.DPIVPNTarget{}, false
		}
		v := *n.Vless
		v.Host = "192.0.2.1"
		c.Vless = &v
	case KindTrojan:
		if n.Trojan == nil {
			return api.DPIVPNTarget{}, false
		}
		v := *n.Trojan
		v.Host = "192.0.2.1"
		c.Trojan = &v
	case KindVMess:
		if n.Vmess == nil {
			return api.DPIVPNTarget{}, false
		}
		v := *n.Vmess
		v.Host = "192.0.2.1"
		c.Vmess = &v
	case KindHTTP:
		if n.Proxy == nil {
			return api.DPIVPNTarget{}, false
		}
		v := *n.Proxy
		v.Host = "192.0.2.1"
		c.Proxy = &v
	case KindJSON:
		if n.JSON == nil {
			return api.DPIVPNTarget{}, false
		}
		v := *n.JSON
		v.Host = "192.0.2.1"
		c.JSON = &v
	default:
		return api.DPIVPNTarget{}, false
	}
	return vpnTargetOf(&c)
}

// vpnBypassRunning is whether the engine runs with the VPN servers' bypass.
func vpnBypassRunning() bool {
	dpi.Lock()
	defer dpi.Unlock()
	return dpi.run.on && dpi.run.vpn != ""
}

// vpnBypassWanted is whether a start would run the VPN servers' bypass.
func vpnBypassWanted() bool {
	on, _ := dpiVPNSelection()
	dpi.Lock()
	defer dpi.Unlock()
	return on && dpi.run.on
}

// ensureVPNTarget records the server n is about to dial and, when the engine
// runs the VPN bypass and did not know it, has the engine take it — waiting up
// to wait. n has been through preResolveHost.
func ensureVPNTarget(n *Node, wait time.Duration) {
	t, ok := vpnTargetOf(n)
	if !ok {
		return
	}
	fresh := noteVPNTargets(t)
	if !fresh || !vpnBypassWanted() {
		return
	}
	waitVPNApplied(wait)
}

// prepareVPNTargets records the servers of a PING ALL or SPEED ALL before it
// starts, so the engine takes them in one change rather than one test at a
// time. Only while the bypass runs: otherwise the tests resolve their servers
// themselves, one by one, as they always have.
func prepareVPNTargets(entries []*ConfigEntry) {
	if !vpnBypassWanted() {
		return
	}
	if collectVPNTargets(entries, 15*time.Second) {
		waitVPNApplied(5 * time.Second)
	}
}

// waitVPNApplied asks for the engine to take the list as it is now and waits
// until it has, or until wait is over.
func waitVPNApplied(wait time.Duration) {
	dpiVPN.Lock()
	want := dpiVPN.gen
	if dpiVPN.applied >= want {
		dpiVPN.Unlock()
		return
	}
	if !dpiVPN.started {
		dpiVPN.started = true
		go vpnApplyLoop()
	}
	done := dpiVPN.done
	dpiVPN.Unlock()
	select {
	case dpiVPN.kick <- struct{}{}:
	default:
	}
	deadline := time.After(wait)
	for {
		select {
		case <-done:
		case <-deadline:
			return
		}
		dpiVPN.Lock()
		ok := dpiVPN.applied >= want
		done = dpiVPN.done
		dpiVPN.Unlock()
		if ok {
			return
		}
	}
}

// markVPNApplied records that the engine has the list of generation gen and
// wakes whoever waits for it.
func markVPNApplied(gen uint64) {
	dpiVPN.Lock()
	if gen > dpiVPN.applied {
		dpiVPN.applied = gen
	}
	close(dpiVPN.done)
	dpiVPN.done = make(chan struct{})
	dpiVPN.Unlock()
}

// vpnApplyLoop hands the engine the list whenever asked: as a new list for its
// files, or — when the list needs a port, a kind of server or an address the
// engine was not started with — by starting it again.
func vpnApplyLoop() {
	for range dpiVPN.kick {
		time.Sleep(vpnApplyDebounce)
		dpiOp.Lock()
		dpiVPN.Lock()
		gen := dpiVPN.gen
		list := vpnTargetListLocked()
		dpiVPN.Unlock()
		dpi.Lock()
		h, run := dpi.h, dpi.run
		dpi.Unlock()
		switch {
		case !run.on:
			// Nothing runs; the next start takes the list as it is.
		case run.vpn == "":
			// The engine runs for the sites only: the switch was turned on after
			// it started, or there was no server then. A start takes it now.
			if on, _ := dpiVPNSelection(); on {
				restartForVPN("the VPN servers' bypass has its first servers")
				gen = 0 // the start marked what it took
			}
		case h != nil:
			if err := h.DPIVPNTargets(list); err != nil {
				restartForVPN("the VPN servers need a new start: " + err.Error())
				gen = 0
			} else {
				dpi.Lock()
				dpi.run.vpnTargets = len(list)
				dpi.Unlock()
			}
		}
		dpiOp.Unlock()
		if gen != 0 {
			markVPNApplied(gen)
		}
		broadcastDPI()
	}
}

// restartForVPN starts the engine again on the current settings and list.
// dpiOp is held.
func restartForVPN(why string) {
	vlog("info", "DPI bypass: restarting the engine (%s)", why)
	if err := startDPILocked(); err != nil {
		vlog("warning", "DPI bypass: the restart was refused: %v", err)
		syncDPIAfterFailure()
		dpi.Lock()
		if dpi.run.on {
			dpi.warn = "the change was not applied: " + err.Error()
		} else {
			dpi.note = "the bypass could not be restarted: " + err.Error()
		}
		dpi.Unlock()
		markVPNApplied(0) // wake the waiters: there is nothing better coming
	}
}

// vpnBypassRow is the session panel's line for the VPN servers' bypass: the
// strategy the engine runs with, or off — and why, when it is switched on and
// still not running.
func vpnBypassRow() SessionFactRow {
	on, _ := dpiVPNSelection()
	dpi.Lock()
	run := dpi.run
	dpi.Unlock()
	r := SessionFactRow{Label: "DPI bypass for the VPN server", Value: "off"}
	switch {
	case run.on && run.vpn != "":
		r.Value = run.vpn
	case on && !run.on:
		r.Note = vpnNoteEngineOff
	case on:
		r.Note = vpnNoteNoServers
	}
	return r
}

// sitesBypassRow is the session panel's line for the sites' half: the preset
// the engine runs with for them, or off.
func sitesBypassRow() SessionFactRow {
	dpi.Lock()
	run := dpi.run
	dpi.Unlock()
	r := SessionFactRow{Label: "DPI bypass for sites", Value: "off"}
	if run.on && len(run.services)+len(run.own) > 0 {
		r.Value = run.preset
	}
	return r
}

// The notes under that line.
const (
	vpnNoteEngineOff = "On in the settings; the DPI bypass itself is off."
	vpnNoteNoServers = "On in the settings; it starts with the first VPN server connected or tested."
)

// How long a test and a connection wait for the engine to take a new server.
// A test waits less: a PING ALL took its servers at the start already, and one
// test more or less measured without the bypass is not worth a stall.
const (
	vpnTestWait    = 2 * time.Second
	vpnConnectWait = 4 * time.Second
)
