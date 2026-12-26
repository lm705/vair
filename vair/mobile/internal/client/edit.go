package client

import (
	"errors"

	"vair/mobile/internal/form"
	"vair/mobile/internal/lists"
)

var (
	errGone        = errors.New("this server is not in the list any more")
	errNotEditable = errors.New("this configuration cannot be edited")
)

// Form is a server as the user edits it (link.ConfigForm, in JSON).
func (c *Client) Form(list, key string) (string, error) {
	raw := c.Link(list, key)
	if raw == "" {
		return "", errGone
	}
	f, err := form.Of(raw)
	if err != nil {
		return "", errNotEditable
	}
	return text(f), nil
}

// Edit changes a server to what the form says, and says in which list it is now. A
// connection to it is made anew, unless only its name is another one.
func (c *Client) Edit(list, key, filled string) (string, error) {
	f, err := form.Read(filled)
	if err != nil {
		return "", err
	}
	raw, err := form.Link(f)
	if err != nil {
		return "", err
	}
	chosen := c.lists.Chosen()
	renamed := form.Same(c.Link(list, key), raw)
	now, ok, err := c.lists.Edit(list, key, raw, renamed)
	if err == nil && !ok {
		err = errGone
	}
	if err != nil {
		return "", err
	}
	c.tell()
	// The fastest server of a list may be this one. One of a subscription is still
	// there as it was.
	auto := false
	if used := c.opened.Load(); used != nil && chosen.Key == "" && list == lists.Own {
		to := used.to.Load()
		auto = to.List == list && to.Key == key
	}
	switch {
	case !auto && (chosen.List != list || chosen.Key != key):
	case renamed:
		c.renamed(now)
	case c.wanted():
		c.Connect()
	}
	return now.List, nil
}

// renamed goes on with the connection there is, to the server under its new name.
func (c *Client) renamed(s lists.Placed) {
	if c.server.Load() == nil {
		return // none is picked yet, or none is wanted
	}
	c.server.Store(&s.Server)
	if used := c.opened.Load(); used != nil {
		used.to.Store(&s)
	}
	if now := c.told.Load(); now != nil {
		c.app.State(now.name, s.Name, now.ms, now.detail)
	}
}
