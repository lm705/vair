package client

import (
	"cmp"
	"context"
	"errors"
	"net/http"
	"strings"
	"time"

	"vair/internal/subscription"
	"vair/mobile/internal/fetch"
	"vair/mobile/internal/lists"
)

// Loading subscriptions, each from its sources. A source's address is the key to it,
// and asking for it from the phone's own address shows the provider the site and the
// site the phone. So once the user has pressed Connect it is asked for through the
// server and in no other way. Without a connection Vair asks only when the user says
// so: there may be no server yet to go through.

var (
	errNotConnected = errors.New("not connected: a subscription is loaded through the server")
	errPlainAddress = errors.New("an address without encryption (http) is loaded only through the server")
	errNoServers    = errors.New("no servers found")
)

// VairList is the project's own list of free servers, for a phone without any.
const VairList = "https://raw.githubusercontent.com/lm705/vair/refs/heads/main/vless_alive.txt"

// mirror is asked when VairList cannot be had, as on the desktop.
const mirror = "https://raw.githack.com/lm705/vair/main/vless_alive.txt"

// source is one of a list.
type source struct {
	list string
	id   int
}

// Refresh loads a subscription, for the user. It returns at once. What cannot be
// loaded without the server is loaded when it answers.
func (c *Client) Refresh(list string) {
	l, _ := c.lists.Get(list)
	for _, s := range l.Sources {
		if !s.Off {
			c.ask(list, s.ID)
		}
	}
	go c.load(list, false)
}

// ask notes that the user wants a source loaded.
func (c *Client) ask(list string, id int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.asked[source{list, id}] = true
}

// refreshDue loads what the user still waits for and the sources whose time has come,
// one after another, and has the servers tested where the user wants it. It is called
// when the server has just answered, when the user takes the phone, and by the clock
// that plan sets.
func (c *Client) refreshDue() {
	c.mu.Lock()
	ctx := c.errands
	c.mu.Unlock()
	all, _ := c.lists.All()
	var test []lists.List
	for _, l := range all {
		if c.up.Load() == nil {
			break
		}
		if c.load(l.ID, true) && l.Refresh.Test != "" {
			test = append(test, l)
		}
	}
	c.plan()
	go func() {
		for _, l := range test { // the speeds of two lists at once would be of neither
			<-c.begin(ctx, l.ID, "", Wanted{Speed: l.Refresh.Test == lists.TestSpeed})
		}
	}()
}

// plan sets the clock to when the next source is due. It does not wake a phone that
// sleeps: what is due by then is loaded when the phone is taken.
func (c *Client) plan() {
	if c.up.Load() == nil {
		return
	}
	all, _ := c.lists.All()
	now, next := time.Now(), time.Duration(-1)
	for _, l := range all {
		for _, s := range l.Sources {
			if wait, ok := l.Wait(s, now); ok && (next < 0 || wait < next) {
				next = wait
			}
		}
	}
	if next >= 0 {
		c.clock.Reset(max(next, time.Minute))
	}
}

// load asks the sources of a list that the user wants loaded, and with due the ones
// whose time has come. It says whether one of them has given its servers.
func (c *Client) load(list string, due bool) (loaded bool) {
	tried := map[int]bool{}
	defer func() {
		if len(tried) > 0 {
			c.tell()
		}
	}()
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.busy[list].loading {
		return false // and that one asks them all
	}
	ctx := c.errands
	for ctx.Err() == nil { // or Connect or Disconnect came in between
		s, ok := c.next(list, due, tried)
		if !ok {
			break
		}
		tried[s.ID] = true
		c.setLoading(list, true)
		through, err := c.way(s.Address)
		c.mu.Unlock()
		c.tell()
		if err == nil {
			err = c.fetch(ctx, through, list, s)
		}
		c.noted(ctx, list, s, err)
		loaded = loaded || err == nil
		c.mu.Lock()
	}
	c.setLoading(list, false)
	return loaded
}

// setLoading notes whether a list is being loaded. Caller holds c.mu.
func (c *Client) setLoading(list string, now bool) {
	w := c.busy[list]
	w.loading = now
	c.busy[list] = w
}

// next is the source of a list to ask now. Caller holds c.mu.
func (c *Client) next(list string, due bool, tried map[int]bool) (lists.Source, bool) {
	l, _ := c.lists.Get(list)
	for _, s := range l.Sources {
		if s.Off || tried[s.ID] {
			continue
		}
		if c.asked[source{list, s.ID}] {
			return s, true
		}
		if wait, ok := l.Wait(s, time.Now()); due && ok && wait == 0 {
			return s, true
		}
	}
	return lists.Source{}, false
}

// fetch loads a source.
func (c *Client) fetch(ctx context.Context, through fetch.Dial, list string, s lists.Source) error {
	tr := fetch.Transport(through)
	defer tr.CloseIdleConnections()
	client := &http.Client{Transport: tr, CheckRedirect: subscription.Redirect}
	links, about, err := subscription.Fetch(ctx, client, s.Address, c.agent)
	if err != nil && s.Address == VairList && ctx.Err() == nil {
		links, about, err = subscription.Fetch(ctx, client, mirror, c.agent)
	}
	if err != nil || ctx.Err() != nil {
		return cmp.Or(err, ctx.Err())
	}
	if links = split(links); len(links) == 0 {
		return errNoServers
	}
	_, err = c.lists.Loaded(list, s.ID, links, about, time.Now())
	c.save(err)
	c.first()
	return nil
}

// noted keeps how it went with a source. One that waits for the server is still
// asked for.
func (c *Client) noted(ctx context.Context, list string, s lists.Source, err error) {
	if ctx.Err() != nil {
		return // cut short: it says nothing of the source
	}
	if err != errNotConnected && err != errPlainAddress {
		c.mu.Lock()
		delete(c.asked, source{list, s.ID})
		c.mu.Unlock()
	}
	if err != nil {
		why := subscription.ErrText(err)
		c.phone.Log("warning", "%s did not load: %s", subscription.ForLog(s.Address), why)
		c.save(c.lists.NotLoaded(list, s.ID, why, time.Now()))
	}
}

// way is how a source is asked for now. Caller holds c.mu.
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
