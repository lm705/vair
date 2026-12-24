package dpi

import (
	"context"
	"fmt"
	"net/netip"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"vair/helper/api"
	"vair/helper/zapret"

	"vair/internal/link"

	"vair/internal/enginecfg"
)

// The bypass for the VPN servers' own handshake (3.0.0; UDP servers 3.1.0):
// which servers the engine's first profiles apply to, and keeping that list
// current.
//
// A server becomes a target when this program is about to dial it — a
// connection, a PING or SPEED test, an AUTO sweep — after its name has been
// resolved the way those resolve it (preResolveHost: the bootstrap resolver,
// not the system's). Only a server whose handshake the engine can tell apart
// (link.Node.Handshake):
//
//   - TLS over TCP, REALITY included — its address, port and the server name
//     the handshake carries;
//   - QUIC — its address, port and the ports it hops between;
//   - WireGuard, WARP included — its address and port.
//
// They go to the helper (see helper/zapret/vpn.go) for the kinds whose
// strategy is chosen. The UDP servers' addresses go into the engine's capture
// itself, so it takes at most api.MaxVPNUDPServers of them: the server of the
// connection first, then the most recently used.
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

var vpnList = struct {
	sync.Mutex
	used    map[api.DPIVPNTarget]uint64 // target → when it was last dialled, as a count
	seq     uint64                      // the count
	conn    api.DPIVPNTarget            // the server of the latest connection, first in the list
	sent    map[api.DPIVPNTarget]bool   // the list the engine has, as last sent
	gen     uint64                      // bumped when a target is added
	applied uint64                      // the gen the engine has
	done    chan struct{}               // closed when an apply finishes
	kick    chan struct{}
	started bool
}{used: map[api.DPIVPNTarget]uint64{}, done: make(chan struct{}), kick: make(chan struct{}, 1)}

// vpnKinds are the strategies of a start or a run for each kind of server, ""
// for a kind without the bypass.
type vpnKinds struct {
	TLS, QUIC, WireGuard string
}

func (k vpnKinds) any() bool { return k.TLS != "" || k.QUIC != "" || k.WireGuard != "" }

// of is the strategy for a target's kind (api.VPNProto*, "" for TLS).
func (k vpnKinds) of(proto string) string {
	switch proto {
	case api.VPNProtoQUIC:
		return k.QUIC
	case api.VPNProtoWireGuard:
		return k.WireGuard
	}
	return k.TLS
}

// onlyWith keeps the strategies of the kinds the targets have: a kind with no
// server gets no profile in the engine, and the run says so.
func (k vpnKinds) onlyWith(ts []api.DPIVPNTarget) vpnKinds {
	var out vpnKinds
	for _, t := range ts {
		switch t.Proto {
		case api.VPNProtoQUIC:
			out.QUIC = k.QUIC
		case api.VPNProtoWireGuard:
			out.WireGuard = k.WireGuard
		default:
			out.TLS = k.TLS
		}
	}
	return out
}

// vpnTargetsOf are the targets of a node's connection, once preResolveHost has
// put addresses in the place of names: its server first, then the one the
// download half of an xhttp connection dials beside it. None for a server the
// bypass does not act on.
func vpnTargetsOf(n *link.Node) []api.DPIVPNTarget {
	var out []api.DPIVPNTarget
	if t, ok := vpnTargetOf(n); ok {
		out = append(out, t)
	}
	d := n.XHTTPDownload()
	if t, ok := vpnTargetAt(d.Handshake(), d.Address(), d.Port()); ok && !slices.Contains(out, t) {
		out = append(out, t)
	}
	return out
}

// vpnTargetOf is the target of a node's own server.
func vpnTargetOf(n *link.Node) (api.DPIVPNTarget, bool) {
	return vpnTargetAt(n.Handshake(), n.Host, n.Port)
}

// vpnTargetAt is a server at host and port whose connections open with h; false
// for one the bypass does not act on, and for one still named rather than
// addressed.
func vpnTargetAt(h link.Handshake, host string, port int) (api.DPIVPNTarget, bool) {
	if h.Kind == link.NoHandshake {
		return api.DPIVPNTarget{}, false
	}
	ip, err := netip.ParseAddr(strings.TrimSpace(host))
	if err != nil || port < 1 || port > 65535 {
		return api.DPIVPNTarget{}, false
	}
	t := api.DPIVPNTarget{IP: ip.Unmap().String(), Port: port}
	switch h.Kind {
	case link.QUICHandshake:
		t.Proto = api.VPNProtoQUIC
	case link.WireGuardHandshake:
		t.Proto = api.VPNProtoWireGuard
	}
	if t.Proto != "" {
		// A UDP server is matched by address and ports alone.
		t.Ports = vpnHopPorts(h.Ports, port)
	} else if s := strings.ToLower(strings.TrimSpace(h.SNI)); s != "" {
		if _, err := netip.ParseAddr(s); err != nil {
			t.SNI = s
		}
	}
	// The service refuses the whole list over one server it does not accept, and
	// the bypass with it — and subscriptions have such lines: a notice at
	// 127.0.0.1, a server name that is not a name. The first is no server; the
	// second goes by its address alone.
	if !vpnTargetAccepted(t) {
		t.SNI = ""
		if !vpnTargetAccepted(t) {
			return api.DPIVPNTarget{}, false
		}
	}
	return t, true
}

func vpnTargetAccepted(t api.DPIVPNTarget) bool {
	_, err := zapret.CleanVPNTargets([]api.DPIVPNTarget{t})
	return err == nil
}

// vpnHopPorts is the ports a server hops between as the helper takes them —
// "20000-30000,443", merged, without the server's own port on its own — from
// what a link writes ("20000-30000,443" or sing-box's "20000:30000"). An entry
// that is not a port or a range is left out, as sing-box leaves it out; past
// api.MaxVPNPortRanges the rest is too, and those hops go without the bypass.
func vpnHopPorts(spec string, port int) string {
	type r struct{ lo, hi int }
	var rs []r
	for _, part := range strings.Split(spec, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		lo, hi, ok := strings.Cut(strings.ReplaceAll(part, ":", "-"), "-")
		if !ok {
			hi = lo
		}
		a, errA := strconv.Atoi(strings.TrimSpace(lo))
		b, errB := strconv.Atoi(strings.TrimSpace(hi))
		if errA != nil || errB != nil || a < 1 || b > 65535 || a > b {
			continue
		}
		rs = append(rs, r{a, b})
	}
	sort.Slice(rs, func(i, j int) bool { return rs[i].lo < rs[j].lo })
	var merged []r
	for _, x := range rs {
		if n := len(merged); n > 0 && x.lo <= merged[n-1].hi+1 {
			if x.hi > merged[n-1].hi {
				merged[n-1].hi = x.hi
			}
			continue
		}
		merged = append(merged, x)
	}
	var out []string
	for _, x := range merged {
		if x.lo == port && x.hi == port {
			continue // the server's own port is the target's Port already
		}
		if len(out) == api.MaxVPNPortRanges {
			break
		}
		if x.lo == x.hi {
			out = append(out, strconv.Itoa(x.lo))
		} else {
			out = append(out, fmt.Sprintf("%d-%d", x.lo, x.hi))
		}
	}
	return strings.Join(out, ",")
}

// noteVPNTargets records targets as used now. fresh is true when one was not
// on the list.
func noteVPNTargets(ts ...api.DPIVPNTarget) (fresh bool) {
	vpnList.Lock()
	defer vpnList.Unlock()
	for _, t := range ts {
		if _, ok := vpnList.used[t]; !ok {
			fresh = true
		}
		vpnList.seq++
		vpnList.used[t] = vpnList.seq
	}
	if fresh {
		vpnList.gen++
		trimVPNTargetsLocked()
	}
	return fresh
}

// trimVPNTargetsLocked drops the least recently used past the bound — never the
// server of the connection: tests of a long list would take it out of the
// engine while it is the one being used.
func trimVPNTargetsLocked() {
	if len(vpnList.used) <= vpnTargetsMax {
		return
	}
	type tu struct {
		t api.DPIVPNTarget
		u uint64
	}
	all := make([]tu, 0, len(vpnList.used))
	for t, u := range vpnList.used {
		if t != vpnList.conn {
			all = append(all, tu{t, u})
		}
	}
	sort.Slice(all, func(i, j int) bool { return all[i].u < all[j].u })
	for _, x := range all[:len(vpnList.used)-vpnTargetsMax] {
		delete(vpnList.used, x.t)
	}
}

// vpnTargetList is the list as the helper takes it for the kinds k has a
// strategy for: the connection's server first, then the most recently used,
// with at most api.MaxVPNUDPServers addresses of UDP servers.
func vpnTargetList(k vpnKinds) []api.DPIVPNTarget {
	vpnList.Lock()
	defer vpnList.Unlock()
	return vpnTargetListLocked(k)
}

func vpnTargetListLocked(k vpnKinds) []api.DPIVPNTarget {
	out := make([]api.DPIVPNTarget, 0, len(vpnList.used))
	for t := range vpnList.used {
		if k.of(t.Proto) != "" {
			out = append(out, t)
		}
	}
	conn := vpnList.conn
	sort.Slice(out, func(i, j int) bool {
		if ci, cj := out[i] == conn, out[j] == conn; ci != cj {
			return ci
		}
		return vpnList.used[out[i]] > vpnList.used[out[j]]
	})
	udp := map[string]bool{}
	kept := out[:0]
	for _, t := range out {
		if t.Proto != "" && !udp[t.IP] {
			if len(udp) == api.MaxVPNUDPServers {
				continue
			}
			udp[t.IP] = true
		}
		kept = append(kept, t)
	}
	if len(kept) > api.MaxVPNTargets {
		kept = kept[:api.MaxVPNTargets]
	}
	return kept
}

// vpnStrategyOfKind keeps the chosen strategy if the sets offer it for that
// kind of server, else their first of that kind; "" when they offer none.
func vpnStrategyOfKind(id string, m api.DPIManifest, proto string) string {
	first := ""
	for _, v := range m.VPN {
		if vpnItemKind(v) != proto {
			continue
		}
		if v.ID == id {
			return id
		}
		if first == "" {
			first = v.ID
		}
	}
	return first
}

// vpnItemKind is a strategy's kind as a target names it: "" for TLS.
func vpnItemKind(v api.DPIItem) string {
	if v.Kind == api.VPNProtoTLS {
		return ""
	}
	return v.Kind
}

// reconcileVPNStrategy keeps the chosen strategy for the TLS servers if the
// sets still offer it, else the first they offer; "" when they offer none.
func reconcileVPNStrategy(id string, m api.DPIManifest) string {
	return vpnStrategyOfKind(id, m, "")
}

// chosenKinds is the strategy a start runs for each kind of server: the
// switch and the chosen strategies checked against the sets — or, during a
// pass of the strategy picker, the one strategy it tries.
func chosenKinds(m api.DPIManifest) vpnKinds {
	if vpnOverride.set { // a pass of the strategy picker (pick_vpn.go)
		var k vpnKinds
		switch vpnOverride.kind {
		case api.VPNProtoQUIC:
			k.QUIC = vpnOverride.strategy
		case api.VPNProtoWireGuard:
			k.WireGuard = vpnOverride.strategy
		default:
			k.TLS = vpnOverride.strategy
		}
		return k
	}
	chosen := Load()
	if !chosen.VPN {
		return vpnKinds{}
	}
	quic, wg := chosen.VPNQUIC, chosen.VPNWireGuard
	k := vpnKinds{TLS: reconcileVPNStrategy(chosen.VPNStrategy, m)}
	if quic != "" {
		k.QUIC = vpnStrategyOfKind(quic, m, api.VPNProtoQUIC)
	}
	if wg != "" {
		k.WireGuard = vpnStrategyOfKind(wg, m, api.VPNProtoWireGuard)
	}
	return k
}

// planVPNRequest is the VPN half of a start, the strategies it was planned for,
// and the generation of the list it carries, for markVPNApplied once the engine
// has it. The request is nil when the switch is off, the sets offer no strategy
// for a kind chosen, or no server of those kinds is known. With none known yet,
// the servers of the open tab are looked up first — the user has just asked for
// the bypass, and these are the servers they are about to use. A kind goes in
// only with servers of its own.
func planVPNRequest(m api.DPIManifest) (*api.DPIVPN, vpnKinds, uint64) {
	k := chosenKinds(m)
	if !k.any() {
		if Load().VPN && !vpnOverride.set {
			Logf("warning", "DPI bypass: the installed sets have no strategy for the VPN servers — the bypass runs for the sites only")
		}
		return nil, k, 0
	}
	if len(vpnTargetList(k)) == 0 {
		seedVPNTargets()
	}
	vpnList.Lock()
	ts, gen := vpnTargetListLocked(k), vpnList.gen
	vpnList.Unlock()
	if len(ts) == 0 {
		return nil, k, 0
	}
	run := k.onlyWith(ts)
	return &api.DPIVPN{Strategy: run.TLS, QUIC: run.QUIC, WireGuard: run.WireGuard, Targets: ts}, k, gen
}

// seedVPNTargets looks up the servers of the open tab and records the ones the
// bypass works on — with a bound on how many and how long, since a start waits
// on it.
func seedVPNTargets() {
	raws := OpenTab()
	if len(raws) > 512 {
		raws = raws[:512]
	}
	collectVPNTargets(raws, 10*time.Second)
}

// collectVPNTargets resolves the configurations' servers, in parallel, and
// records those the bypass works on. Returns whether one was new.
func collectVPNTargets(raws []string, budget time.Duration) bool {
	if len(raws) == 0 {
		return false
	}
	deadline := time.Now().Add(budget)
	sem := make(chan struct{}, 16)
	var mu sync.Mutex
	var found []api.DPIVPNTarget
	var wg sync.WaitGroup
	for _, raw := range raws {
		if time.Now().After(deadline) {
			break
		}
		sem <- struct{}{}
		wg.Add(1)
		go func(raw string) {
			defer wg.Done()
			defer func() { <-sem }()
			n, err := link.ParseNode(raw)
			if err != nil || enginecfg.UnsupportedReason(n) != "" {
				return
			}
			if vpnTargetNamed(n) && Resolve(n) != nil {
				return
			}
			mu.Lock()
			found = append(found, vpnTargetsOf(n)...)
			mu.Unlock()
		}(raw)
	}
	wg.Wait()
	return noteVPNTargets(found...)
}

// vpnTargetBeforeResolve is the target a node's server would be once its name is
// resolved, at a stand-in address.
func vpnTargetBeforeResolve(n *link.Node) (api.DPIVPNTarget, bool) {
	return vpnTargetAt(n.Handshake(), vpnStandInAddress, n.Port)
}

const vpnStandInAddress = "192.0.2.1"

// vpnTargetNamed reports whether a server of the node's that the bypass would
// take is still a name — so a lookup is made only for those.
func vpnTargetNamed(n *link.Node) bool {
	named := func(h link.Handshake, host string, port int) bool {
		_, now := vpnTargetAt(h, host, port)
		_, then := vpnTargetAt(h, vpnStandInAddress, port)
		_, err := netip.ParseAddr(strings.TrimSpace(host))
		return !now && then && err != nil
	}
	d := n.XHTTPDownload()
	return named(n.Handshake(), n.Host, n.Port) || d.Address() != "" && named(d.Handshake(), d.Address(), d.Port())
}

// vpnBypassWanted is whether the running engine was started for the VPN
// servers' bypass — with servers already, or waiting for its first.
func vpnBypassWanted() bool {
	bypass.Lock()
	defer bypass.Unlock()
	return bypass.run.on && bypass.run.vpnWant.any()
}

// setVPNSent records the list the engine has now.
func setVPNSent(ts []api.DPIVPNTarget) {
	vpnList.Lock()
	defer vpnList.Unlock()
	vpnList.sent = make(map[api.DPIVPNTarget]bool, len(ts))
	for _, t := range ts {
		vpnList.sent[t] = true
	}
}

// vpnTargetSent reports whether an address is a server the engine acts on.
func vpnTargetSent(ip string) bool {
	vpnList.Lock()
	defer vpnList.Unlock()
	for t := range vpnList.sent {
		if t.IP == ip {
			return true
		}
	}
	return false
}

// EnsureServer records the server a test is about to dial and, when the
// engine runs the VPN bypass for its kind and did not know it, has the engine
// take it — waiting for it up to vpnTestWait. n has been through preResolveHost.
func EnsureServer(n *link.Node) { ensureServer(n, vpnTestWait, false) }

// EnsureConnServer is EnsureServer for the server a connection dials:
// it goes first in the list, and is taken even when it was known already but
// left out — of the UDP servers, only so many fit in the engine.
func EnsureConnServer(n *link.Node) { ensureServer(n, vpnConnectWait, true) }

func ensureServer(n *link.Node, wait time.Duration, conn bool) {
	ts := vpnTargetsOf(n)
	if conn {
		own, _ := vpnTargetOf(n)
		vpnList.Lock()
		vpnList.conn = own // the zero one too: the session panel says so
		vpnList.Unlock()
	}
	if len(ts) == 0 {
		return
	}
	fresh := noteVPNTargets(ts...)
	bypass.Lock()
	run := bypass.run
	bypass.Unlock()
	missing := false
	vpnList.Lock()
	for _, t := range ts {
		if vpnMissingLocked(t, fresh, conn, run.on && run.vpnWant.of(t.Proto) != "") {
			missing = true
		}
	}
	vpnList.Unlock()
	if missing {
		waitVPNApplied(wait)
	}
}

// vpnMissingLocked is whether a dial of t has to wait for the engine to take
// the list, asking for it when nothing else has. vpnList is held.
func vpnMissingLocked(t api.DPIVPNTarget, fresh, conn, wanted bool) bool {
	if !wanted || vpnList.sent[t] {
		return false
	}
	if !fresh && vpnList.applied >= vpnList.gen {
		// Known, but not in what the engine has. A connection asks for the list
		// again. A test does not when the server is a UDP one: their addresses
		// are part of the engine's start, so each such test of a PING ALL past
		// the limit would restart the engine; it goes without the bypass instead.
		if !conn && t.Proto != "" {
			return false
		}
		vpnList.gen++
	}
	return true
}

// PrepareServers records the servers of a PING ALL or SPEED ALL before it
// starts, so the engine takes them in one change rather than one test at a
// time. Only while the bypass runs: otherwise the tests resolve their servers
// themselves, one by one, as they always have.
func PrepareServers(raws []string) {
	WaitStart(context.Background())
	if !vpnBypassWanted() {
		return
	}
	if collectVPNTargets(raws, 15*time.Second) {
		waitVPNApplied(5 * time.Second)
	}
}

// waitVPNApplied asks for the engine to take the list as it is now and waits
// until it has, or until wait is over.
func waitVPNApplied(wait time.Duration) {
	vpnList.Lock()
	want := vpnList.gen
	if vpnList.applied >= want {
		vpnList.Unlock()
		return
	}
	if !vpnList.started {
		vpnList.started = true
		go vpnApplyLoop()
	}
	done := vpnList.done
	vpnList.Unlock()
	select {
	case vpnList.kick <- struct{}{}:
	default:
	}
	deadline := time.After(wait)
	for {
		select {
		case <-done:
		case <-deadline:
			return
		}
		vpnList.Lock()
		ok := vpnList.applied >= want
		done = vpnList.done
		vpnList.Unlock()
		if ok {
			return
		}
	}
}

// markVPNApplied records that the list of generation gen has been dealt with —
// the engine has it, or would not take it, and nothing better is coming — and
// wakes whoever waits for it.
func markVPNApplied(gen uint64) {
	vpnList.Lock()
	if gen > vpnList.applied {
		vpnList.applied = gen
	}
	close(vpnList.done)
	vpnList.done = make(chan struct{})
	vpnList.Unlock()
}

// vpnApplyLoop hands the engine the list whenever asked: as a new list for its
// files, or — when the list needs a port, a kind of server or an address the
// engine was not started with — by starting it again.
func vpnApplyLoop() {
	for range vpnList.kick {
		time.Sleep(vpnApplyDebounce)
		engineOp.Lock()
		bypass.Lock()
		h, run := bypass.h, bypass.run
		bypass.Unlock()
		vpnList.Lock()
		gen := vpnList.gen
		list := vpnTargetListLocked(run.vpnWant)
		vpnList.Unlock()
		switch {
		case !run.on:
			// Nothing runs; the next start takes the list as it is.
		case run.vpnWant.onlyWith(list) != run.vpn:
			// The list has a kind of server the engine was started without — its
			// first servers, say: a start adds that kind's profile.
			restartForVPN("the VPN servers' bypass has servers of a new kind")
		case !run.vpn.any():
			// No server of a kind the bypass is for: nothing to hand over.
		case h != nil:
			if err := h.DPIVPNTargets(list); err != nil {
				restartForVPN("the VPN servers need a new start: " + err.Error())
			} else {
				setVPNSent(list)
				bypass.Lock()
				bypass.run.vpnTargets = len(list)
				bypass.Unlock()
			}
		}
		engineOp.Unlock()
		markVPNApplied(gen)
		announce()
	}
}

// restartForVPN starts the engine again on the current settings and list.
// engineOp is held.
func restartForVPN(why string) {
	Logf("info", "DPI bypass: restarting the engine (%s)", why)
	if err := startLocked(); err != nil {
		Logf("warning", "DPI bypass: the restart was refused: %v", err)
		syncAfterFailure()
		bypass.Lock()
		if bypass.run.on {
			bypass.warn = "the change was not applied: " + err.Error()
		} else {
			bypass.note = "the bypass could not be restarted: " + err.Error()
		}
		bypass.Unlock()
	}
}

// ServerBypass is the bypass of the server the connection dials: the strategy
// the engine runs with for a server of its kind, or "" — and why, when the
// bypass is switched on.
func ServerBypass() (strategy, note string) {
	on, run := Load().VPN, runNow()
	vpnList.Lock()
	server := vpnList.conn
	taken := vpnList.sent[server]
	vpnList.Unlock()
	strategy = run.vpn.of(server.Proto)
	switch {
	case !on:
		return "", ""
	case server.IP == "":
		return "", vpnNoteNoHandshake
	case !run.on:
		return "", vpnNoteEngineOff
	case strategy != "" && taken:
		return strategy, ""
	case run.vpnWant.of(server.Proto) == "":
		return "", vpnNoteNoStrategy
	}
	return "", vpnNoteNotTaken
}

// SitesBypass is the preset the engine runs with for the sites, "" while it has
// none.
func SitesBypass() string {
	if run := runNow(); run.on && len(run.services)+len(run.own) > 0 {
		return run.preset
	}
	return ""
}

// The notes under that line.
const (
	vpnNoteEngineOff   = "On in the settings; the DPI bypass itself is off."
	vpnNoteNoHandshake = "On in the settings; it does not act on servers of this kind."
	vpnNoteNoStrategy  = "On in the settings; its switch for servers of this kind is off."
	vpnNoteNotTaken    = "On in the settings; the bypass engine has not taken this server."
)

// How long a test and a connection wait for the engine to take a new server.
// A test waits less: a PING ALL took its servers at the start already, and one
// test more or less measured without the bypass is not worth a stall.
const (
	vpnTestWait    = 2 * time.Second
	vpnConnectWait = 4 * time.Second
)
