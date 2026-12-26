package client

import (
	"time"

	"vair/internal/enginecfg"
	"vair/mobile/internal/check"
	"vair/mobile/internal/keeper"
	"vair/mobile/internal/settings"
)

// What the window shows of the connection, in JSON.

type connectionView struct {
	Server   *serverView `json:"server,omitempty"` // none while the fastest one is being looked for
	Auto     bool        `json:"auto"`             // it is the fastest of its list, and not the user's choice
	Since    int64       `json:"since,omitempty"`  // Unix time of the first answer after Connect
	Down     int64       `json:"down"`             // bytes through the server since Connect
	Up       int64       `json:"up"`
	Exit     *check.Exit `json:"exit,omitempty"` // once it has been asked for
	Leaks    *leaksView  `json:"leaks,omitempty"`
	Outdated bool        `json:"outdated"` // the settings were changed after Connect
	Past     pastView    `json:"past"`
}

// pastView is what goes around the VPN by the settings of the connection, or by
// those there are when there is none.
type pastView struct {
	Mode      string   `json:"mode"`
	Countries []string `json:"countries,omitempty"`
	Sites     int      `json:"sites"` // of the user's own list
	Apps      int      `json:"apps"`
	Only      int      `json:"only"` // so many apps go through the VPN and all the others around it; 0 is not so
	IPv6      bool     `json:"ipv6"`
	LAN       bool     `json:"lan"`
}

// tally is what a connection has come to since Connect: the engines under it come
// and go, each with a count of its own.
type tally struct {
	since    time.Time
	down, up int64
	exit     *check.Exit
	leaks    *leaksView
}

func (t *tally) add(p *keeper.Pulse) {
	t.down += p.Heard.Load()
	t.up += p.Left.Load()
}

// Connection is how the connection stands.
func (c *Client) Connection() string {
	s := c.set.Load().Full()
	if w := c.wish.Load(); w != nil {
		s = w.Settings
	}
	v := connectionView{Auto: c.lists.Chosen().Key == "", Outdated: c.outdated(), Past: pastView{
		Mode: s.Mode, Sites: len(s.Direct), Apps: len(s.Outside()), Only: len(s.Inside()), IPv6: s.IPv6 == enginecfg.IPv6Direct, LAN: !s.CloseLAN,
	}}
	if s.Mode == settings.Countries {
		v.Past.Countries = s.Countries
	}
	v.Server = c.inUse()
	c.mu.Lock()
	now := c.tally
	c.mu.Unlock()
	if used := c.opened.Load(); used != nil {
		now.add(used.Traffic())
	}
	v.Since, v.Down, v.Up, v.Exit = unix(now.since), now.down, now.up, now.exit
	if now.leaks != nil && now.leaks.network == c.phone.Network() { // another one may let out more
		v.Leaks = now.leaks
	}
	return text(v)
}

// inUse is the server connected to, or being connected to, as its list has it
// now: it may have been tested since.
func (c *Client) inUse() *serverView {
	s := c.server.Load()
	if s == nil {
		return nil
	}
	now := *s
	if used := c.opened.Load(); used != nil {
		to := used.to.Load()
		for _, s := range c.lists.Servers(to.List) {
			if s.Key == to.Key {
				now = s
			}
		}
	}
	shown := show(now)
	return &shown
}

// AskExit finds out the address the sites see, for the user who has asked for it.
// It is asked through the server and in no other way.
func (c *Client) AskExit() error {
	through := c.up.Load()
	if through == nil {
		return errNoConnection
	}
	c.mu.Lock()
	ctx := c.errands
	c.mu.Unlock()
	e, err := check.AskExit(ctx, *through)
	if err != nil {
		return err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.up.Load() == through { // or it is of a connection that is gone
		c.tally.exit = &e
	}
	return nil
}
