package client

import (
	"crypto/rand"
	"encoding/json"
	"path/filepath"
	"reflect"
	"strings"

	"vair/mobile/internal/engine"
	"vair/mobile/internal/rules"
	"vair/mobile/internal/settings"
)

// Settings are the settings, in JSON, with the defaults in their places.
func (c *Client) Settings() string { return text(c.set.Load().Full()) }

// Set keeps other settings. A connection there is goes on as it is: they are the
// next one's.
func (c *Client) Set(changed string) error {
	var s settings.Settings
	if err := json.Unmarshal([]byte(changed), &s); err != nil {
		return err
	}
	return c.put(s)
}

func (c *Client) put(s settings.Settings) error {
	s = s.Full()
	if s.Share.On && s.Share.Pass == "" {
		s.Share.Pass = strings.ToLower(rand.Text()[:12]) // to be typed on another device
	}
	if err := s.Save(c.dir); err != nil {
		return err
	}
	c.set.Store(&s)
	c.tell() // Auto may have other lists
	if !c.wanted() {
		c.phone.AskNamesOf(s.DirectDNS)
	}
	return nil
}

// outdated says whether the connection goes by other settings than the user has
// now.
func (c *Client) outdated() bool {
	w := c.wish.Load()
	return w != nil && !reflect.DeepEqual(plain(w.Settings), plain(*c.set.Load()))
}

// plain is the settings to be compared: a list emptied is as one never filled, and
// what the connection does not go by is nothing to it, as the countries of another
// mode, how Auto picks, and a port nobody listens on.
func plain(s settings.Settings) settings.Settings {
	s = s.Full()
	if s.Mode != settings.Countries {
		s.Countries = nil
	}
	s.Auto = settings.Auto{}
	if !s.Share.On {
		s.Share = settings.Share{}
	}
	s.Apps, s.Chosen, s.OnlyChosen = s.Outside(), s.Inside(), false
	for _, l := range []*[]string{&s.Countries, &s.Block, &s.Direct, &s.Proxy, &s.Apps, &s.Chosen} {
		if len(*l) == 0 {
			*l = nil
		}
	}
	return s
}

// wishNow makes the settings the user has now the ones of the connection about to
// begin.
func (c *Client) wishNow() *engine.Wish {
	w := &engine.Wish{Settings: c.set.Load().Full(), Lists: filepath.Join(c.dir, "rules"), Name: strings.ToLower(rand.Text()) + ".invalid"}
	if err := rules.Prepare(w.Lists, w.Settings); err != nil {
		c.phone.Log("error", "the lists of the routing mode: %v", err)
	}
	c.phone.AskNamesOf(w.DirectDNS)
	c.wish.Store(w)
	return w
}
