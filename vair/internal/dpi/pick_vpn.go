package dpi

import (
	"context"
	"errors"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	"vair/helper/api"

	"vair/internal/link"

	"vair/internal/enginecfg"
)

// The strategy picker for the VPN servers' bypass (3.0.0; per kind of server
// since 3.1.0). Which strategy gets
// a blocked server's handshake through depends on the network, so the only way
// to know is to try: the servers of the open tab are pinged with the bypass
// off, then once per strategy with the engine running on it, and the window is
// told how many answered each time — the count Igareck's users compare by hand,
// made here in one go. Nothing is applied by itself: the best is offered.
//
// The pings are the ones PING ALL makes (core sets Ping), on a few
// dozen servers, outside the table: the rows keep their own results. They go to
// the servers directly whatever the connection, so a session may stay up; a
// restart of the engine between strategies leaves its own connection alone.

// VPNPickRow is one pass: with the bypass off (Strategy "") or on one
// strategy.
type VPNPickRow struct {
	Strategy string `json:"strategy"`
	// Alive counts the servers that answered; Revived, those of them that did
	// not without the bypass — what the strategy is for.
	Alive    int `json:"alive"`
	Revived  int `json:"revived"`
	MedianMs int `json:"median_ms,omitempty"`
	// Error: the engine would not start on this strategy.
	Error string `json:"error,omitempty"`
}

// VPNPickState is the picker's progress and result, sent as dpi_vpn_pick
// events and kept until the next run.
type VPNPickState struct {
	// Kind is the kind of server the run is for: "tls", "quic" or
	// "wireguard" (api.VPNProto*).
	Kind    string `json:"kind"`
	Running bool   `json:"running"`
	Step    int    `json:"step"`
	Steps   int    `json:"steps"`
	Current string `json:"current"`
	// Servers is how many servers a pass pings.
	Servers   int          `json:"servers"`
	Baseline  *VPNPickRow  `json:"baseline,omitempty"`
	Rows      []VPNPickRow `json:"rows"`
	Best      string       `json:"best,omitempty"`
	Cancelled bool         `json:"cancelled,omitempty"`
	Finished  int64        `json:"finished,omitempty"`
}

var (
	vpnPicking atomic.Bool
	vpnPick    struct {
		sync.Mutex
		st     VPNPickState
		cancel context.CancelFunc
	}
	// vpnOverride makes a start run a given VPN strategy ("" = none) for one
	// kind of server (api.VPNProto*, "" for TLS) and none for the others,
	// whatever the settings say — the picker's passes. Read and written under
	// engineOp.
	vpnOverride struct {
		set      bool
		kind     string
		strategy string
	}
)

// maxVPNPickServers bounds the servers a pass pings: enough to compare, few
// enough that a run of every strategy stays within minutes. Fewer of the UDP
// ones: the engine holds so many addresses of theirs, the connection's server
// among them, and the servers past them would be pinged without the strategy
// and count against it.
const (
	maxVPNPickServers    = 30
	maxVPNPickUDPServers = api.MaxVPNUDPServers - 1
)

// VPNPickStatus is the picker's state now.
func VPNPickStatus() VPNPickState {
	vpnPick.Lock()
	defer vpnPick.Unlock()
	out := vpnPick.st
	out.Rows = append([]VPNPickRow{}, vpnPick.st.Rows...)
	if b := vpnPick.st.Baseline; b != nil {
		c := *b
		out.Baseline = &c
	}
	return out
}

func broadcastVPNPick() {
	Emit("dpi_vpn_pick", VPNPickStatus())
}

// vpnPickServers are the servers a run pings: the open tab's configurations
// the bypass works on with the strategies of one kind ("" for TLS), in the
// table's order, at most maxVPNPickServers (maxVPNPickUDPServers).
func vpnPickServers(kind string) []string {
	limit := maxVPNPickServers
	if kind != "" {
		limit = maxVPNPickUDPServers
	}
	var out []string
	for _, raw := range OpenTab() {
		if len(out) >= limit {
			break
		}
		n, err := link.ParseNode(raw)
		if err != nil || enginecfg.UnsupportedReason(n) != "" {
			continue
		}
		if t, ok := vpnTargetOf(n); ok && t.Proto == kind {
			out = append(out, raw)
		} else if t, ok := vpnTargetBeforeResolve(n); ok && t.Proto == kind {
			out = append(out, raw)
		}
	}
	return out
}

// vpnPickKind is a kind as the window names it ("tls", "quic", "wireguard")
// in the form a target and a strategy carry it ("" for TLS); false for none.
func vpnPickKind(kind string) (string, bool) {
	switch kind {
	case "", api.VPNProtoTLS:
		return "", true
	case api.VPNProtoQUIC, api.VPNProtoWireGuard:
		return kind, true
	}
	return "", false
}

// StartVPNPick starts a run over the strategies of one kind of server
// ("tls", "quic", "wireguard") and one group (see StartPick) in the
// background. Progress and the result arrive as dpi_vpn_pick events.
func StartVPNPick(kind, group string) error {
	kind, ok := vpnPickKind(kind)
	if !ok {
		return errors.New("no such kind of VPN server")
	}
	if TestsRunning() {
		return errors.New("PING ALL, SPEED ALL or IP ALL is running — wait for it to finish")
	}
	if err := beginStrategyCheck(&vpnPicking); err != nil {
		return err
	}
	fail := func(err error) error {
		vpnPicking.Store(false)
		return err
	}
	m := Manifest()
	if vpnStrategyOfKind("", m, kind) == "" {
		return fail(errors.New(map[string]string{
			"":                    "the installed package has no strategies for the VPN servers",
			api.VPNProtoQUIC:      "the installed package has no strategies for QUIC servers",
			api.VPNProtoWireGuard: "the installed package has no strategies for WireGuard servers",
		}[kind]))
	}
	servers := vpnPickServers(kind)
	if len(servers) == 0 {
		return fail(errors.New(map[string]string{
			"":                    "the open tab has no configuration over TLS or REALITY to check",
			api.VPNProtoQUIC:      "the open tab has no QUIC configuration to check",
			api.VPNProtoWireGuard: "the open tab has no WireGuard configuration to check",
		}[kind]))
	}
	strategies := make([]string, 0, len(m.VPN))
	for _, v := range m.VPN {
		if vpnItemKind(v) == kind && InPickGroup(v.Group, group) {
			strategies = append(strategies, v.ID)
		}
	}
	if len(strategies) == 0 {
		return fail(errors.New("this group has no strategies to check"))
	}
	ctx, cancel := context.WithCancel(context.Background())
	vpnPick.Lock()
	vpnPick.st = VPNPickState{Kind: vpnKindName(kind), Running: true, Steps: 1 + len(strategies), Servers: len(servers), Rows: []VPNPickRow{}}
	vpnPick.cancel = cancel
	vpnPick.Unlock()
	broadcastVPNPick()
	go runVPNPick(ctx, kind, servers, strategies)
	return nil
}

// CancelVPNPick stops a run after the pass in progress; the bypass is put
// back as it was.
func CancelVPNPick() {
	vpnPick.Lock()
	c := vpnPick.cancel
	vpnPick.Unlock()
	if c != nil {
		c()
	}
}

// vpnKindName is a kind as the window names it: "tls" for "".
func vpnKindName(kind string) string {
	if kind == "" {
		return api.VPNProtoTLS
	}
	return kind
}

func runVPNPick(ctx context.Context, kind string, servers []string, strategies []string) {
	// The servers first, looked up and on the list, so every pass's engine
	// starts with all of them.
	collectVPNTargets(servers, 15*time.Second)

	giveBack := borrowEngine()
	defer func() {
		vpnOverride.set, vpnOverride.kind, vpnOverride.strategy = false, "", ""
		giveBack()
		vpnPick.Lock()
		vpnPick.st.Running, vpnPick.st.Current = false, ""
		vpnPick.st.Finished = time.Now().Unix()
		vpnPick.cancel = nil
		vpnPick.Unlock()
		vpnPicking.Store(false)
		broadcastVPNPick()
		announce()
	}()

	set := func(f func(s *VPNPickState)) {
		vpnPick.Lock()
		f(&vpnPick.st)
		vpnPick.Unlock()
		broadcastVPNPick()
	}
	cancelled := func() bool {
		if ctx.Err() != nil {
			set(func(s *VPNPickState) { s.Cancelled = true })
			return true
		}
		return false
	}

	// The baseline: the sites' bypass as chosen, the servers' off.
	vpnOverride.set, vpnOverride.kind, vpnOverride.strategy = true, "", ""
	plan := planStart(Manifest())
	if len(plan.services) > 0 || len(plan.own) > 0 || len(plan.subnets) > 0 {
		if err := startWith(""); err != nil {
			stopLocked()
		}
	} else {
		stopLocked()
	}
	base := pingVPNServers(ctx, servers)
	set(func(s *VPNPickState) {
		row := scoreVPNRow("", base, nil)
		s.Baseline, s.Step = &row, 1
	})
	if cancelled() {
		return
	}

	for _, id := range strategies {
		set(func(s *VPNPickState) { s.Current = id })
		vpnOverride.set, vpnOverride.kind, vpnOverride.strategy = true, kind, id
		row := VPNPickRow{Strategy: id}
		if err := startWith(""); err != nil {
			row.Error = err.Error()
		} else {
			select {
			case <-time.After(pickSettle):
			case <-ctx.Done():
			}
			if ctx.Err() == nil {
				res := pingVPNServers(ctx, servers)
				if id == "auto" && ctx.Err() == nil {
					// Auto moves a server to the next strategy when a handshake
					// fails; it is judged on a second round, as a user's second
					// ping would see it.
					res = pingVPNServers(ctx, servers)
				}
				row = scoreVPNRow(id, res, base)
			}
		}
		if cancelled() {
			return
		}
		set(func(s *VPNPickState) {
			s.Rows = append(s.Rows, row)
			s.Step++
			s.Best = bestVPNRow(s.Rows)
		})
	}
	st := VPNPickStatus()
	Logf("info", "VPN strategy check (%s): %d of %d servers answer without the bypass; best %q", st.Kind, st.Baseline.Alive, st.Servers, st.Best)
}

// pingVPNServers pings the servers the way PING ALL does, outside the table:
// the delay of each, or -1.
func pingVPNServers(ctx context.Context, servers []string) []int64 {
	out := make([]int64, len(servers))
	sem := make(chan struct{}, PingWidth())
	var wg sync.WaitGroup
	for i, raw := range servers {
		out[i] = -1
		if ctx.Err() != nil {
			break
		}
		sem <- struct{}{}
		wg.Add(1)
		go func(i int, raw string) {
			defer wg.Done()
			defer func() { <-sem }()
			n, err := link.ParseNode(raw)
			if err != nil {
				return
			}
			out[i] = Ping(ctx, n)
		}(i, raw)
	}
	wg.Wait()
	return out
}

// scoreVPNRow totals one pass against the baseline (nil for the baseline).
func scoreVPNRow(strategy string, delays, base []int64) VPNPickRow {
	row := VPNPickRow{Strategy: strategy}
	var alive []int64
	for i, d := range delays {
		if d < 0 {
			continue
		}
		alive = append(alive, d)
		if base != nil && i < len(base) && base[i] < 0 {
			row.Revived++
		}
	}
	row.Alive = len(alive)
	if len(alive) > 0 {
		sort.Slice(alive, func(i, j int) bool { return alive[i] < alive[j] })
		row.MedianMs = int(alive[len(alive)/2])
	}
	return row
}

// bestVPNRow is the strategy offered: the most servers answering, then the
// most revived, then the fastest. "" when none answered more than without the
// bypass would — there is nothing to offer then.
func bestVPNRow(rows []VPNPickRow) string {
	best := -1
	for i, r := range rows {
		if r.Error != "" || r.Revived == 0 {
			continue
		}
		if best < 0 {
			best = i
			continue
		}
		b := rows[best]
		switch {
		case r.Alive != b.Alive:
			if r.Alive > b.Alive {
				best = i
			}
		case r.Revived != b.Revived:
			if r.Revived > b.Revived {
				best = i
			}
		case r.MedianMs < b.MedianMs:
			best = i
		}
	}
	if best < 0 {
		return ""
	}
	return rows[best].Strategy
}

// UseVPNStrategy makes id the chosen strategy for its kind of server and
// turns the VPN servers' bypass on with it — what the picker's "use" does. A
// running engine restarts on it; a stopped one is started.
func UseVPNStrategy(id string) error {
	if err := strategyCheckRunning(); err != nil {
		return err
	}
	m := Manifest()
	if s := Load(); !chooseVPNStrategy(&s, m, id) {
		return errors.New("the installed package has no such strategy")
	}
	old, now := Change(func(s *Settings) { chooseVPNStrategy(s, m, id) })
	if runNow().on {
		AfterSettingsChange(old, now)
		return nil
	}
	// Off: this half alone comes on, as its switch in the panel would.
	return SetPart("vpn", true)
}

// chooseVPNStrategy turns the VPN servers' bypass on in s with id as the
// strategy of its kind of server; false when the sets have no such strategy.
func chooseVPNStrategy(s *Settings, m api.DPIManifest, id string) bool {
	for _, v := range m.VPN {
		if v.ID != id {
			continue
		}
		s.VPN = true
		switch vpnItemKind(v) {
		case api.VPNProtoQUIC:
			s.VPNQUIC = id
		case api.VPNProtoWireGuard:
			s.VPNWireGuard = id
		default:
			s.VPNStrategy = id
		}
		return true
	}
	return false
}
