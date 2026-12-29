package client

import (
	"fmt"
	"strings"
	"time"

	"vair/internal/enginecfg"
	"vair/mobile/internal/crash"
	"vair/mobile/internal/engine"
	"vair/mobile/internal/lists"
	"vair/mobile/internal/phone"
	"vair/mobile/internal/settings"
)

// state is what the app was told of the connection.
type state struct {
	name   string
	ms     int64
	detail string // without names
	at     time.Time
}

func (s *state) String() string {
	if s == nil {
		return "not connected, and not to be"
	}
	out := s.name
	if s.ms > 0 {
		out += fmt.Sprintf(", %d ms", s.ms)
	}
	if s.detail != "" {
		out += ": " + s.detail
	}
	return out
}

// note keeps a state for the report, and says it in the log.
func (c *Client) note(name string, ms int64, detail string) {
	s := &state{name, ms, phone.Nameless(detail), time.Now()}
	if was := c.told.Swap(s); was == nil || was.String() != s.String() {
		c.phone.Log("info", "%s", s)
	}
}

// Report describes the connection to somebody who is to find a fault in it: what
// kind of a server, which settings, and what the last crash said. It is there to
// be sent away, so it counts the servers, the sites and the apps the user has and
// names none.
func (c *Client) Report() string {
	var out strings.Builder
	line := func(name, format string, args ...any) { fmt.Fprintf(&out, name+": "+format+"\n", args...) }
	line("engines", "%s", engine.Version())
	now := c.told.Load()
	line("state", "%s", now)
	if now != nil {
		line("since", "%s", now.at.Format(time.DateTime))
	}
	line("server", "%s", c.kindOfServer())

	all, counts := c.lists.All()
	for i, l := range all {
		kind := "subscription"
		switch {
		case l.ID == lists.Own:
			kind = "own"
		case l.Sources[0].Address == VairList:
			kind = "Vair's"
		}
		line("list", "%s, %d servers%s", kind, counts[i], c.more(l))
	}

	s := c.set.Load().Full()
	mode := s.Mode
	if mode == settings.Countries {
		mode += " " + strings.Join(s.Countries, " ")
	}
	line("mode", "%s", mode)
	line("own sites", "%d blocked, %d direct, %d through the VPN", len(s.Block), len(s.Direct), len(s.Proxy))
	if only := len(s.Inside()); only > 0 {
		line("apps through the VPN", "%d, the others past it", only)
	} else {
		line("apps past the VPN", "%d", len(s.Outside()))
	}
	line("DNS through the VPN", "%s", kindOfDNS(s.TunnelDNS, settings.AutoDNS))
	line("direct DNS", "%s", kindOfDNS(s.DirectDNS, settings.DefaultDirectDNS))
	line("IPv6", "%s", s.IPv6)
	line("local network closed", "%t", s.CloseLAN)
	line("TLS fingerprint", "%s", s.Fingerprint)
	line("Mux", "%d", s.Mux)
	line("Auto", "%d lists as one, by speed %t, slower than %d ms is left", len(s.Auto.Lists), s.Auto.BySpeed, s.Auto.Slow)
	line("shared", "%t, open to anybody %t, port %d", s.Share.On, s.Share.Open, s.Share.Port)
	if c.outdated() {
		line("settings", "changed after Connect")
	}
	line("network", "%s", c.network())
	c.mu.Lock()
	if found := c.tally.leaks; found != nil {
		line("leaks", "%s", verdicts(found.Found))
	}
	c.mu.Unlock()
	if n := c.blame.Count(); n > 0 {
		line("left alone", "%d servers Vair crashed with", n)
	}
	if text, when := crash.Last(c.dir); text != "" {
		line("last crash of the library", "%s\n%s", when.Format(time.DateTime), text)
	}
	return out.String()
}

// more is what the user has set for a list, and what is wrong with it.
func (c *Client) more(l lists.List) string {
	var out strings.Builder
	if n := len(l.Sources); n > 1 {
		off := 0
		for _, s := range l.Sources {
			if s.Off {
				off++
			}
		}
		fmt.Fprintf(&out, ", %d sources, %d of them off", n, off)
	}
	if n := len(l.Exclude.Rules); n > 0 && !l.Exclude.Off {
		_, hidden := c.lists.Unfiltered(l.ID)
		fmt.Fprintf(&out, ", %d exclusions hide %d more", n, hidden)
	}
	switch {
	case l.Refresh.Off:
		out.WriteString(", is not loaded anew by itself")
	case l.Refresh.Minutes > 0:
		fmt.Fprintf(&out, ", loaded anew every %d minutes", l.Refresh.Minutes)
	}
	if l.Refresh.Test != "" {
		out.WriteString(", then tested: " + l.Refresh.Test)
	}
	if s, ok := l.Problem(); ok {
		out.WriteString(", " + phone.Nameless(s.Problem))
	}
	return out.String()
}

// kindOfServer is what is chosen, and the server in use, by its kind alone.
func (c *Client) kindOfServer() string {
	chosen := c.lists.Chosen()
	how := "chosen by the user"
	switch {
	case chosen.List == "":
		return "none is chosen"
	case chosen.Key == "":
		how = "picked by Auto"
	}
	s := c.server.Load()
	if s == nil && chosen.Key != "" {
		read := lists.Read(chosen.Link)
		s = &read
	}
	if s == nil {
		return how
	}
	v := show(*s)
	return strings.Join(strings.Fields(v.Protocol+" "+v.Security+" "+v.Network), " ") + ", " + how
}

// kindOfDNS says how a server is asked. Which one the user has chosen is their
// own: the address may have an account in it.
func kindOfDNS(server, usual string) string {
	switch server {
	case usual:
		return "the usual"
	case settings.NetworkDNS:
		return "the network's"
	}
	if d, ok := enginecfg.ParseDNSServer(server); ok {
		return "another, " + d.Type
	}
	return "another"
}

// network is the kind of the network the phone is on.
func (c *Client) network() string {
	if !c.phone.Online() {
		return "none"
	}
	kind := "unknown"
	nets, _ := c.phone.Networks()
	for _, n := range nets {
		if n.Index == c.phone.Network().Index {
			kind = fmt.Sprintf("%s, MTU %d, %d DNS servers", n.Type, n.MTU, len(n.DNS))
		}
	}
	if c.phone.HasIPv6() {
		return kind + ", with IPv6"
	}
	return kind + ", without IPv6"
}
