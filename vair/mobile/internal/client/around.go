package client

import (
	"net/netip"
	"slices"

	"vair/internal/enginecfg"
	"vair/mobile/internal/engine"
	"vair/mobile/internal/settings"
)

// What the window shows of who uses the connection, in JSON: the apps of the
// phone, and the other devices.

type usedView struct {
	ID      int64  `json:"id"`
	Network string `json:"network"`
	Host    string `json:"host"` // the site's name, or its address when there is none
	Port    uint16 `json:"port"`
	Address string `json:"address,omitempty"` // that the app itself knows, when it is a real one and there is a name too
	Direct  bool   `json:"direct"`
	Reason  string `json:"reason"` // engine.ByMode…
	Device  string `json:"device,omitempty"`
	App     int32  `json:"app"` // its number in the system, -1 for not known
	Began   int64  `json:"began"`
	Ended   int64  `json:"ended,omitempty"`
	Down    int64  `json:"down"`
	Up      int64  `json:"up"`
}

// Connections are the connections there are now, the latest first, and while the
// user looks at them the ones that have ended since too.
func (c *Client) Connections() string {
	out := []usedView{}
	if used := c.opened.Load(); used != nil {
		for _, x := range used.Connections() {
			out = append(out, asView(x))
		}
	}
	return text(out)
}

func asView(x engine.Connection) usedView {
	v := usedView{ID: x.ID, Network: x.Network, Host: x.Name, Port: x.To.Port(), Direct: x.Direct, Reason: x.Reason, App: x.App,
		Began: unix(x.Began), Ended: unix(x.Ended), Down: x.Down, Up: x.Up}
	if x.Device {
		v.Device = x.From.Addr().String()
	}
	if at := x.To.Addr(); at.IsValid() && !isPlaceholder(at) {
		if v.Host == "" {
			v.Host = at.String()
		} else if v.Host != at.String() {
			v.Address = at.String()
		}
	}
	return v
}

var placeholders = []netip.Prefix{netip.MustParsePrefix(enginecfg.IPv4FakeRange), netip.MustParsePrefix(enginecfg.IPv6FakeRange)}

// isPlaceholder says whether an address is what an app is given for a name that is
// not looked up here.
func isPlaceholder(a netip.Addr) bool {
	return slices.ContainsFunc(placeholders, func(p netip.Prefix) bool { return p.Contains(a) })
}

// WatchConnections says whether the user looks at the connections.
func (c *Client) WatchConnections(on bool) {
	c.watching.Store(on)
	if used := c.opened.Load(); used != nil {
		used.Watch(on)
	}
}

type sharingView struct {
	Addresses []string `json:"addresses"`
	Port      int      `json:"port"`
	User      string   `json:"user,omitempty"`
	Pass      string   `json:"pass,omitempty"`
	Problem   string   `json:"problem,omitempty"`
}

// Sharing is where another device finds the proxy now, "" when the connection
// there is has none.
func (c *Client) Sharing() string {
	used, w := c.opened.Load(), c.wish.Load()
	if used == nil || w == nil || !w.Share.On || c.up.Load() == nil {
		return ""
	}
	v := sharingView{Port: w.Share.Port}
	if v.Addresses, v.Problem = used.Shared(); v.Addresses == nil {
		v.Addresses = []string{}
	}
	if !w.Share.Open {
		v.User, v.Pass = settings.ShareUser, w.Share.Pass
	}
	return text(v)
}
