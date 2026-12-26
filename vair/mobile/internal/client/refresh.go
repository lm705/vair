package client

import (
	"errors"
	"net/http"
	"strings"
	"time"

	"vair/internal/subscription"
	"vair/mobile/internal/fetch"
)

// Loading subscriptions. A subscription's address is the key to it, and asking
// for it from the phone's own address shows the provider the site and the site
// the phone. So once the user has pressed Connect it is asked for through the
// server and in no other way. Without a connection Vair asks only when the user
// says so: there may be no server yet to go through.

var (
	errNotConnected = errors.New("not connected: a subscription is loaded through the server")
	errPlainAddress = errors.New("an address without encryption (http) is loaded only through the server")
	errNoServers    = errors.New("no servers found")
)

// VairList is the project's own list of free servers, for a phone without any.
const VairList = "https://raw.githubusercontent.com/lm705/vair/refs/heads/main/vless_alive.txt"

// mirror is asked when VairList cannot be had, as on the desktop.
const mirror = "https://raw.githack.com/lm705/vair/main/vless_alive.txt"

// Refresh loads a subscription, for the user. It returns at once. What cannot be
// loaded without the server is loaded when it answers.
func (c *Client) Refresh(list string) {
	c.mu.Lock()
	c.asked[list] = true
	c.mu.Unlock()
	go c.load(list)
}

// refreshDue loads the subscriptions whose time has come, one after another. It
// is called when the server has just answered, and when the user takes the phone:
// there is no timer to wake it for that.
func (c *Client) refreshDue() {
	all, _ := c.lists.All()
	for _, l := range all {
		if c.up.Load() == nil {
			return
		}
		c.mu.Lock()
		asked := c.asked[l.ID]
		c.mu.Unlock()
		if asked || l.Due(time.Now()) {
			c.load(l.ID)
		}
	}
}

func (c *Client) load(id string) {
	l, ok := c.lists.Get(id)
	if !ok || l.Address == "" {
		return
	}
	c.mu.Lock()
	w := c.busy[id]
	if w.loading {
		c.mu.Unlock()
		return
	}
	w.loading = true
	c.busy[id] = w
	ctx := c.errands
	through, err := c.way(l.Address)
	c.mu.Unlock()
	c.tell()
	defer func() {
		c.mu.Lock()
		w := c.busy[id]
		w.loading = false
		c.busy[id] = w
		c.mu.Unlock()
		c.tell()
	}()

	var links []string
	var about *subscription.Meta
	if err == nil {
		tr := fetch.Transport(through)
		defer tr.CloseIdleConnections()
		client := &http.Client{Transport: tr, CheckRedirect: subscription.Redirect}
		links, about, err = subscription.Fetch(ctx, client, l.Address, c.agent)
		if err != nil && l.Address == VairList && ctx.Err() == nil {
			links, about, err = subscription.Fetch(ctx, client, mirror, c.agent)
		}
		if links = split(links); err == nil && len(links) == 0 {
			err = errNoServers
		}
	}
	if ctx.Err() != nil {
		return // Connect or Disconnect came in between: this says nothing of the subscription
	}
	if err != errNotConnected && err != errPlainAddress {
		c.mu.Lock()
		delete(c.asked, id)
		c.mu.Unlock()
	}
	if err != nil {
		why := subscription.ErrText(err)
		c.phone.Log("warning", "%s did not load: %s", subscription.ForLog(l.Address), why)
		c.save(c.lists.NotLoaded(id, why, time.Now()))
		return
	}
	_, err = c.lists.Loaded(id, links, about, time.Now())
	c.save(err)
	c.first()
}

// way is how a subscription is asked for now. Caller holds c.mu.
func (c *Client) way(address string) (fetch.Dial, error) {
	if c.stop != nil {
		through := c.up.Load()
		if through == nil {
			return nil, errNotConnected
		}
		return *through, nil
	}
	if !strings.HasPrefix(address, "https://") {
		return nil, errPlainAddress
	}
	return c.phone.Dial, nil
}
