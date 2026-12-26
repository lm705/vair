package engine

import (
	"cmp"
	"encoding/json"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"vair/mobile/internal/check"
	"vair/mobile/internal/phone"
	"vair/mobile/internal/settings"

	"github.com/sagernet/sing-box/adapter"
)

// Connection is one that an app has through Vair, or another device (share.go).
// Together they are a list of the sites visited: it is kept in memory alone, and
// one that has ended is forgotten unless the user is looking at the list.
type Connection struct {
	ID      int64
	Network string         // "tcp" or "udp"
	From    netip.AddrPort // of the app, or of the device
	To      netip.AddrPort // as the app knows it: a placeholder, where a name stands behind it
	Name    string         // of the site, when it is known
	Direct  bool           // it goes around the VPN
	Reason  string         // why it goes its way, one of those below
	Device  bool           // it is another device's
	App     int32          // the app's number in the system, -1 when it is not known
	Began   time.Time
	Ended   time.Time // zero while it is there

	Down, Up int64
}

// Why a connection goes its way.
const (
	ByMode  = "mode"  // a list of the routing mode has it
	ByUser  = "user"  // a list of the user's own has it
	ByLAN   = "lan"   // it is of the local network
	ByCheck = "check" // the address the connection is checked with goes through the VPN in every mode
	ByRest  = "rest"  // none has it
)

// endedMost is how many of the ended ones are kept for the user who looks.
const endedMost = 300

// table are the connections of one engine.
type table struct {
	phone   *phone.Phone
	reasons map[adapter.Rule]string

	mu      sync.Mutex
	last    int64
	all     map[int64]*entry
	watched bool
}

type entry struct {
	Connection
	down, up atomic.Int64
	asked    bool  // whose it is
	talk     *talk // of a UDP port, which may be with other addresses as well
}

func (t *table) open(m adapter.InboundContext, rule adapter.Rule, direct bool) *entry {
	e := &entry{Connection: Connection{
		Network: m.Network, From: m.Source.AddrPort(), Direct: direct, Reason: ByRest, Device: m.Inbound == shareTag, App: -1, Began: time.Now(),
	}}
	to := m.Destination
	e.Name = cmp.Or(m.Domain, to.Fqdn)
	if m.OriginDestination.IsValid() {
		to = m.OriginDestination
	}
	if e.To = to.AddrPort(); to.IsDomain() {
		e.To = netip.AddrPortFrom(netip.Addr{}, to.Port)
	}
	if rule != nil {
		e.Reason = t.reasons[rule]
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	t.last++
	e.ID = t.last
	t.all[e.ID] = e
	if t.watched { // it may be over before the next look
		e.asked = true
		go t.ask(e)
	}
	return e
}

// ask has the system say whose a connection is, which it knows while it is there.
func (t *table) ask(e *entry) {
	if e.Device {
		return
	}
	app := t.phone.Owner(e.Network, e.From, e.To)
	t.mu.Lock()
	e.App = app
	t.mu.Unlock()
}

func (t *table) close(e *entry) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if !e.Ended.IsZero() {
		return
	}
	e.Ended = time.Now()
	if !t.watched {
		delete(t.all, e.ID)
		return
	}
	ended, oldest := 0, e
	for _, x := range t.all {
		if x.Ended.IsZero() {
			continue
		}
		if ended++; x.Ended.Before(oldest.Ended) {
			oldest = x
		}
	}
	if ended > endedMost {
		delete(t.all, oldest.ID)
	}
}

// Watch says whether the user looks at the connections. The ended ones are kept
// for that long and no longer.
func (r *Running) Watch(on bool) {
	t := r.table
	t.mu.Lock()
	defer t.mu.Unlock()
	t.watched = on
	for id, e := range t.all {
		if !on && !e.Ended.IsZero() {
			delete(t.all, id)
		}
		if on && !e.asked && e.Ended.IsZero() {
			e.asked = true
			go t.ask(e)
		}
	}
}

// Connections are the ones there are, the latest first.
func (r *Running) Connections() []Connection {
	t := r.table
	t.mu.Lock()
	defer t.mu.Unlock()
	out := make([]Connection, 0, len(t.all))
	for _, e := range t.all {
		c := e.Connection
		c.Down, c.Up = e.down.Load(), e.up.Load()
		out = append(out, c)
	}
	slices.SortFunc(out, func(a, b Connection) int { return cmp.Compare(b.ID, a.ID) })
	return out
}

// Direct says whether a connection of an app is there that goes around the VPN. A
// port of no address of its own is that port on any.
func (r *Running) Direct(network string, from, to netip.AddrPort) bool {
	t := r.table
	t.mu.Lock()
	defer t.mu.Unlock()
	for _, e := range t.all {
		if e.Direct && !e.Device && e.Network == network && e.From.Port() == from.Port() &&
			(from.Addr().IsUnspecified() || e.From.Addr() == from.Addr()) &&
			(e.To == to || e.talk != nil && e.talk.has(to)) {
			return true
		}
	}
	return false
}

// reasons say of each routing rule of a configuration why it is there.
func reasons(boxConfig []byte, s settings.Settings) (out []string) {
	var c struct {
		Route struct{ Rules []map[string]any }
	}
	_ = json.Unmarshal(boxConfig, &c)
	own := strings.Join(slices.Concat(s.Block, s.Direct, s.Proxy), "\n")
	for _, r := range c.Route.Rules {
		out = append(out, reason(r, own))
	}
	return out
}

func reason(rule map[string]any, own string) string {
	if rule["ip_is_private"] == true {
		return ByLAN
	}
	for _, by := range []string{"domain", "ip_cidr"} {
		names, _ := rule[by].([]any)
		if len(names) != 1 {
			continue
		}
		if host, _, _ := strings.Cut(fmt.Sprint(names[0]), "/"); strings.Contains(check.Pages[0], "//"+host) {
			return ByCheck
		}
	}
	for name, v := range rule {
		if name == "outbound" || name == "action" {
			continue
		}
		values, ok := v.([]any)
		if !ok {
			values = []any{v}
		}
		for _, v := range values {
			// The ending of a country's sites, "ru", is of the mode.
			if text := fmt.Sprint(v); slices.Contains(settings.Known, text) || !strings.Contains(own, text) {
				return ByMode
			}
		}
	}
	return ByUser
}
