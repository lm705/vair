package core

import (
	"fmt"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"vair/helper/api"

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
// not the system's). Only a server whose handshake the engine can tell apart:
//
//   - TLS: VLESS and Trojan over TLS or REALITY, VMess over TLS, an HTTPS
//     proxy, AnyTLS, a raw configuration that says TLS or REALITY — its address,
//     port and the server name the handshake carries;
//   - QUIC: Hysteria2, Hysteria over UDP, TUIC — its address, port and the
//     ports it hops between. Not with obfuscation (salamander, xplus): there is
//     no QUIC Initial to recognise then, for the engine or for a DPI;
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

var dpiVPN = struct {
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

// String is the strategies as the session panel shows them: the TLS one
// alone, as before 3.1.0, or each with its kind once a UDP one runs.
func (k vpnKinds) String() string {
	if k.QUIC == "" && k.WireGuard == "" {
		return k.TLS
	}
	var parts []string
	for _, p := range []struct{ kind, id string }{{"TLS", k.TLS}, {"QUIC", k.QUIC}, {"WireGuard", k.WireGuard}} {
		if p.id != "" {
			parts = append(parts, p.kind+" "+p.id)
		}
	}
	return strings.Join(parts, ", ")
}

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

// vpnTargetOf is the target a node's handshake would be, once preResolveHost
// has put an address in place of its name; false when it has no handshake the
// bypass works on, or no address.
func vpnTargetOf(n *link.Node) (api.DPIVPNTarget, bool) {
	if n == nil {
		return api.DPIVPNTarget{}, false
	}
	var host, sni, security, proto, hops string
	port := n.Port
	switch n.Kind {
	case link.KindVLESS:
		if n.Vless == nil {
			return api.DPIVPNTarget{}, false
		}
		host, sni, security, port = n.Vless.Host, n.Vless.SNI, n.Vless.Security, n.Vless.Port
	case link.KindTrojan:
		if n.Trojan == nil {
			return api.DPIVPNTarget{}, false
		}
		host, sni, security, port = n.Trojan.Host, n.Trojan.SNI, n.Trojan.Security, n.Trojan.Port
		if security == "" {
			security = "tls" // Trojan is TLS unless it says otherwise
		}
	case link.KindVMess:
		if n.Vmess == nil {
			return api.DPIVPNTarget{}, false
		}
		host, sni, security, port = n.Vmess.Host, n.Vmess.SNI, n.Vmess.Security, n.Vmess.Port
	case link.KindHTTP:
		if n.Proxy == nil || !n.Proxy.TLS {
			return api.DPIVPNTarget{}, false
		}
		host, sni, security, port = n.Proxy.Host, n.Proxy.SNI, "tls", n.Proxy.Port
	case link.KindAnyTLS:
		// One TLS connection over TCP, like the others here.
		if n.AnyTLS == nil {
			return api.DPIVPNTarget{}, false
		}
		host, sni, security, port = n.AnyTLS.Host, n.AnyTLS.SNI, "tls", n.AnyTLS.Port
	case link.KindJSON:
		if n.JSON == nil {
			return api.DPIVPNTarget{}, false
		}
		// A raw configuration names its server name deep in its own JSON; it is
		// matched by its address alone.
		host, security, port = n.JSON.Host, n.JSON.Security, n.JSON.Port
	case link.KindHysteria2:
		// Salamander makes every packet noise: no QUIC Initial to act on.
		if n.Hysteria2 == nil || n.Hysteria2.ObfsType != "" {
			return api.DPIVPNTarget{}, false
		}
		host, port, proto, hops = n.Hysteria2.Host, n.Hysteria2.Port, api.VPNProtoQUIC, n.Hysteria2.Ports
	case link.KindHysteria:
		// Hysteria 1 over plain UDP only: xplus obfuscation hides the Initial,
		// and its other transports are not QUIC on the wire.
		if n.Hysteria == nil || n.Hysteria.Obfs != "" || (n.Hysteria.Protocol != "" && n.Hysteria.Protocol != "udp") {
			return api.DPIVPNTarget{}, false
		}
		host, port, proto, hops = n.Hysteria.Host, n.Hysteria.Port, api.VPNProtoQUIC, n.Hysteria.Ports
	case link.KindTUIC:
		if n.TUIC == nil {
			return api.DPIVPNTarget{}, false
		}
		host, port, proto = n.TUIC.Host, n.TUIC.Port, api.VPNProtoQUIC
	case link.KindWireGuard:
		if n.WireGuard == nil {
			return api.DPIVPNTarget{}, false
		}
		host, port, proto = n.WireGuard.Host, n.WireGuard.Port, api.VPNProtoWireGuard
	default:
		return api.DPIVPNTarget{}, false
	}
	if proto == "" {
		switch strings.ToLower(security) {
		case "tls", "reality", "xtls":
		default:
			return api.DPIVPNTarget{}, false
		}
	}
	ip, err := netip.ParseAddr(strings.TrimSpace(host))
	if err != nil || port < 1 || port > 65535 {
		return api.DPIVPNTarget{}, false
	}
	t := api.DPIVPNTarget{IP: ip.Unmap().String(), Port: port, Proto: proto}
	if proto != "" {
		// A UDP server is matched by address and ports alone.
		t.Ports = vpnHopPorts(hops, port)
		return t, true
	}
	if s := strings.ToLower(strings.TrimSpace(sni)); s != "" {
		if _, err := netip.ParseAddr(s); err != nil {
			t.SNI = s
		}
	}
	return t, true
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
	dpiVPN.Lock()
	defer dpiVPN.Unlock()
	for _, t := range ts {
		if _, ok := dpiVPN.used[t]; !ok {
			fresh = true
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
	}
}

// vpnTargetList is the list as the helper takes it for the kinds k has a
// strategy for: the connection's server first, then the most recently used,
// with at most api.MaxVPNUDPServers addresses of UDP servers.
func vpnTargetList(k vpnKinds) []api.DPIVPNTarget {
	dpiVPN.Lock()
	defer dpiVPN.Unlock()
	return vpnTargetListLocked(k)
}

func vpnTargetListLocked(k vpnKinds) []api.DPIVPNTarget {
	out := make([]api.DPIVPNTarget, 0, len(dpiVPN.used))
	for t := range dpiVPN.used {
		if k.of(t.Proto) != "" {
			out = append(out, t)
		}
	}
	conn := dpiVPN.conn
	sort.Slice(out, func(i, j int) bool {
		if ci, cj := out[i] == conn, out[j] == conn; ci != cj {
			return ci
		}
		return dpiVPN.used[out[i]] > dpiVPN.used[out[j]]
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

// dpiVPNKinds is the strategy a start runs for each kind of server: the
// switch and the chosen strategies checked against the sets — or, during a
// pass of the strategy picker, the one strategy it tries.
func dpiVPNKinds(m api.DPIManifest) vpnKinds {
	if vpnOverride.set { // a pass of the strategy picker (dpi_vpn_pick.go)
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
	on, tls := dpiVPNSelection()
	if !on {
		return vpnKinds{}
	}
	quic, wg := dpiVPNUDPSelection()
	k := vpnKinds{TLS: reconcileVPNStrategy(tls, m)}
	if quic != "" {
		k.QUIC = vpnStrategyOfKind(quic, m, api.VPNProtoQUIC)
	}
	if wg != "" {
		k.WireGuard = vpnStrategyOfKind(wg, m, api.VPNProtoWireGuard)
	}
	return k
}

// dpiVPNKindsChosen is dpiVPNKinds against the sets the window knows, for
// whoever has no manifest at hand.
func dpiVPNKindsChosen() vpnKinds { return dpiVPNKinds(DPIManifest()) }

// planVPNRequest is the VPN half of a start, and the strategies it was planned
// for: nil when the switch is off, the sets offer no strategy for a kind
// chosen, or no server of those kinds is known. With none known yet, the servers of the open tab are looked up first
// — the user has just asked for the bypass, and these are the servers they are
// about to use. A kind goes in only with servers of its own.
func planVPNRequest(m api.DPIManifest) (*api.DPIVPN, vpnKinds) {
	k := dpiVPNKinds(m)
	if !k.any() {
		if on, _ := dpiVPNSelection(); on && !vpnOverride.set {
			vlog("warning", "DPI bypass: the installed sets have no strategy for the VPN servers — the bypass runs for the sites only")
		}
		return nil, k
	}
	if len(vpnTargetList(k)) == 0 {
		seedVPNTargets(activeTabID())
	}
	ts := vpnTargetList(k)
	if len(ts) == 0 {
		return nil, k
	}
	dpiVPN.Lock()
	gen := dpiVPN.gen
	dpiVPN.Unlock()
	markVPNApplied(gen)
	run := k.onlyWith(ts)
	return &api.DPIVPN{Strategy: run.TLS, QUIC: run.QUIC, WireGuard: run.WireGuard, Targets: ts}, k
}

// seedVPNTargets looks up the servers of a tab and records the ones the bypass
// works on — with a bound on how many and how long, since a start waits on it.
func seedVPNTargets(tabID string) {
	entries := loadTestEntries(tabID, nil)
	if len(entries) > 512 {
		entries = entries[:512]
	}
	collectVPNTargets(entries, 10*time.Second)
}

// collectVPNTargets resolves the entries' servers, in parallel, and records
// those the bypass works on. Returns whether one was new.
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
			n, err := link.ParseNode(raw)
			if err != nil || enginecfg.UnsupportedReason(n) != "" {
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
func vpnTargetBeforeResolve(n *link.Node) (api.DPIVPNTarget, bool) {
	c := *n
	switch n.Kind {
	case link.KindVLESS:
		if n.Vless == nil {
			return api.DPIVPNTarget{}, false
		}
		v := *n.Vless
		v.Host = "192.0.2.1"
		c.Vless = &v
	case link.KindTrojan:
		if n.Trojan == nil {
			return api.DPIVPNTarget{}, false
		}
		v := *n.Trojan
		v.Host = "192.0.2.1"
		c.Trojan = &v
	case link.KindVMess:
		if n.Vmess == nil {
			return api.DPIVPNTarget{}, false
		}
		v := *n.Vmess
		v.Host = "192.0.2.1"
		c.Vmess = &v
	case link.KindHTTP:
		if n.Proxy == nil {
			return api.DPIVPNTarget{}, false
		}
		v := *n.Proxy
		v.Host = "192.0.2.1"
		c.Proxy = &v
	case link.KindAnyTLS:
		if n.AnyTLS == nil {
			return api.DPIVPNTarget{}, false
		}
		v := *n.AnyTLS
		v.Host = "192.0.2.1"
		c.AnyTLS = &v
	case link.KindJSON:
		if n.JSON == nil {
			return api.DPIVPNTarget{}, false
		}
		v := *n.JSON
		v.Host = "192.0.2.1"
		c.JSON = &v
	case link.KindHysteria2:
		if n.Hysteria2 == nil {
			return api.DPIVPNTarget{}, false
		}
		v := *n.Hysteria2
		v.Host = "192.0.2.1"
		c.Hysteria2 = &v
	case link.KindHysteria:
		if n.Hysteria == nil {
			return api.DPIVPNTarget{}, false
		}
		v := *n.Hysteria
		v.Host = "192.0.2.1"
		c.Hysteria = &v
	case link.KindTUIC:
		if n.TUIC == nil {
			return api.DPIVPNTarget{}, false
		}
		v := *n.TUIC
		v.Host = "192.0.2.1"
		c.TUIC = &v
	case link.KindWireGuard:
		if n.WireGuard == nil {
			return api.DPIVPNTarget{}, false
		}
		v := *n.WireGuard
		v.Host = "192.0.2.1"
		c.WireGuard = &v
	default:
		return api.DPIVPNTarget{}, false
	}
	return vpnTargetOf(&c)
}

// vpnBypassRunning is whether the engine runs with the VPN servers' bypass.
func vpnBypassRunning() bool {
	dpi.Lock()
	defer dpi.Unlock()
	return dpi.run.on && dpi.run.vpn.any()
}

// vpnBypassWanted is whether the running engine was started for the VPN
// servers' bypass — with servers already, or waiting for its first.
func vpnBypassWanted() bool {
	dpi.Lock()
	defer dpi.Unlock()
	return dpi.run.on && dpi.run.vpnWant.any()
}

// setVPNSent records the list the engine has now.
func setVPNSent(ts []api.DPIVPNTarget) {
	dpiVPN.Lock()
	defer dpiVPN.Unlock()
	dpiVPN.sent = make(map[api.DPIVPNTarget]bool, len(ts))
	for _, t := range ts {
		dpiVPN.sent[t] = true
	}
}

// vpnTargetSent reports whether an address is a server the engine acts on.
func vpnTargetSent(ip string) bool {
	dpiVPN.Lock()
	defer dpiVPN.Unlock()
	for t := range dpiVPN.sent {
		if t.IP == ip {
			return true
		}
	}
	return false
}

// ensureVPNTarget records the server a test is about to dial and, when the
// engine runs the VPN bypass for its kind and did not know it, has the engine
// take it — waiting up to wait. n has been through preResolveHost.
func ensureVPNTarget(n *link.Node, wait time.Duration) { ensureVPNTargetFor(n, wait, false) }

// ensureVPNConnTarget is ensureVPNTarget for the server a connection dials:
// it goes first in the list, and is taken even when it was known already but
// left out — of the UDP servers, only so many fit in the engine.
func ensureVPNConnTarget(n *link.Node) { ensureVPNTargetFor(n, vpnConnectWait, true) }

func ensureVPNTargetFor(n *link.Node, wait time.Duration, conn bool) {
	t, ok := vpnTargetOf(n)
	if !ok {
		return
	}
	fresh := noteVPNTargets(t)
	dpi.Lock()
	wanted := dpi.run.on && dpi.run.vpnWant.of(t.Proto) != ""
	dpi.Unlock()
	dpiVPN.Lock()
	if conn {
		dpiVPN.conn = t
	}
	missing := vpnMissingLocked(t, fresh, conn, wanted)
	dpiVPN.Unlock()
	if missing {
		waitVPNApplied(wait)
	}
}

// vpnMissingLocked is whether a dial of t has to wait for the engine to take
// the list, asking for it when nothing else has. dpiVPN is held.
func vpnMissingLocked(t api.DPIVPNTarget, fresh, conn, wanted bool) bool {
	if !wanted || dpiVPN.sent[t] {
		return false
	}
	if !fresh && dpiVPN.applied >= dpiVPN.gen {
		// Known, but not in what the engine has. A connection asks for the list
		// again. A test does not when the server is a UDP one: their addresses
		// are part of the engine's start, so each such test of a PING ALL past
		// the limit would restart the engine; it goes without the bypass instead.
		if !conn && t.Proto != "" {
			return false
		}
		dpiVPN.gen++
	}
	return true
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
		dpi.Lock()
		h, run := dpi.h, dpi.run
		dpi.Unlock()
		dpiVPN.Lock()
		gen := dpiVPN.gen
		list := vpnTargetListLocked(run.vpnWant)
		dpiVPN.Unlock()
		switch {
		case !run.on:
			// Nothing runs; the next start takes the list as it is.
		case run.vpnWant.onlyWith(list) != run.vpn:
			// The list has a kind of server the engine was started without — its
			// first servers, say: a start adds that kind's profile.
			restartForVPN("the VPN servers' bypass has servers of a new kind")
			gen = 0 // the start marked what it took
		case !run.vpn.any():
			// No server of a kind the bypass is for: nothing to hand over.
		case h != nil:
			if err := h.DPIVPNTargets(list); err != nil {
				restartForVPN("the VPN servers need a new start: " + err.Error())
				gen = 0
			} else {
				setVPNSent(list)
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
	case run.on && run.vpn.any():
		r.Value = run.vpn.String()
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
