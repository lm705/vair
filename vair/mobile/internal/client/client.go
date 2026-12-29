// Package client is Vair on a phone: it puts the lists of servers, the engines
// and the keeper together, and does what the user asks.
//
// What goes out to the network from here, and each knows its way: the connection
// (connect.go), the subscriptions (refresh.go), the tests (test.go), the lists of
// the routing modes (rules.go) and the question for the server's own address
// (connection.go).
package client

import (
	"context"
	"errors"
	"maps"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"vair/internal/link"
	"vair/internal/subscription"
	"vair/mobile/internal/crash"
	"vair/mobile/internal/engine"
	"vair/mobile/internal/fetch"
	"vair/mobile/internal/keeper"
	"vair/mobile/internal/lists"
	"vair/mobile/internal/phone"
	"vair/mobile/internal/settings"
)

// App is what is asked of the app (libvair.Platform, where it is explained).
type App interface {
	phone.App
	State(state, server string, ms int64, detail string)
	Changed()
}

// Client is the one Vair of a process.
type Client struct {
	app   App
	phone *phone.Phone
	lists *lists.Lists
	dir   string // of the files
	agent string // the User-Agent of the requests for subscriptions

	set  atomic.Pointer[settings.Settings] // as the user has them now
	wish atomic.Pointer[engine.Wish]       // as the connection has them, nil without one

	moved, woken keeper.Signal

	turn sync.Mutex // Connect and Disconnect, one after the other

	mu   sync.Mutex
	stop context.CancelFunc // nil when disconnected
	done chan struct{}      // closed when nothing of the connection is left
	// errands is what the downloads and the tests run under. They begin before
	// a connection or during it, and none goes on from the one into the other.
	errands    context.Context
	endErrands context.CancelFunc
	busy       map[string]work // by list
	asked      map[source]bool // what the user wants loaded, until it is
	telling    bool
	tally      tally
	passed     []string // the servers the user has left in this connection (SwitchServer)

	rulesTurn   sync.Mutex // one refreshRules at a time
	rulesFailed time.Time  // its

	watching atomic.Bool // the user looks at the connections
	leaving  leaving     // the keeper's thread's

	blame *crash.Blame // the servers that stop Vair

	names  *engine.Names // what the apps were told in the connections there were
	forget *time.Timer   // the names, after a connection; under mu
	clock  *time.Timer   // of the sources that are to be loaded anew (refresh.go)

	opened atomic.Pointer[session]      // the engines there are for the connection
	up     atomic.Pointer[fetch.Dial]   // the way through the server, while it answers
	server atomic.Pointer[lists.Server] // the one picked
	told   atomic.Pointer[state]        // as the app was told last; nil without a connection
}

// work is what is being done with a list.
type work struct {
	loading  bool
	testing  context.CancelFunc
	progress *progress      // of the test
	places   map[string]int // where the servers are shown while it runs (order.go)
}

// Open makes a client that keeps its lists and settings in a folder of the app's. A list that
// cannot be read is said in the log, and the rest is there.
func Open(dir, version string, app App) (*Client, error) {
	c := &Client{
		app: app, phone: phone.New(app), dir: filepath.Join(dir, "vair"), agent: "Vair/" + version,
		moved: keeper.NewSignal(), woken: keeper.NewSignal(),
		busy: map[string]work{}, asked: map[source]bool{}, names: engine.NewNames(),
	}
	c.forget = time.AfterFunc(namesKept, c.names.Forget)
	c.clock = time.AfterFunc(time.Hour, c.refreshDue)
	c.clock.Stop()
	c.errands, c.endErrands = context.WithCancel(context.Background())
	crashed, err := crash.Keep(c.dir)
	if err != nil {
		c.phone.Log("error", "a crash would not be kept: %v", err)
	}
	if c.blame, err = crash.NewBlame(c.dir, version, crashed); err != nil {
		c.phone.Log("error", "a server that stops Vair would not be known again: %v", err)
	}
	set, err := settings.Load(c.dir)
	if err != nil {
		c.phone.Log("error", "the settings are the usual ones again: %v", err)
	}
	c.set.Store(&set)
	c.phone.AskNamesOf(set.Full().DirectDNS)
	if c.lists, err = lists.Open(c.dir); err != nil {
		if c.lists == nil {
			return nil, err
		}
		c.phone.Log("error", "the lists of servers: %v", err)
	}
	return c, nil
}

// NetworkChanged tells which network the phone is on.
func (c *Client) NetworkChanged(n phone.Network) {
	if c.phone.SetNetwork(n) {
		c.phone.Log("info", "network: %s", c.network())
		c.moved.Send()
	}
}

// Wake says that the user has taken the phone. A server not heard from for a while is
// asked now (keeper), and the sources that are due wait for its answer (report): asked
// through one that has died, they would have failed and rested for an hour.
func (c *Client) Wake() {
	c.woken.Send()
	if c.up.Load() == nil {
		return
	}
	if used := c.opened.Load(); used != nil && !used.Traffic().Fresh() {
		c.plan() // in case the keeper has heard from it meanwhile
		return
	}
	go c.refreshDue()
}

// Added is what Add found in a text.
type Added struct {
	Servers       int      `json:"servers"`       // of the user's own that are new
	Known         int      `json:"known"`         // and that were there already
	Subscriptions []string `json:"subscriptions"` // the lists of the addresses in it
}

// Add takes a text the user has pasted: links of servers, a configuration of
// xray, sing-box or Clash, or the addresses of subscriptions, which it loads.
func (c *Client) Add(text string) (Added, error) {
	var out Added
	var rest strings.Builder
	for line := range strings.Lines(strings.TrimPrefix(text, "\ufeff")) {
		address, ok := lists.Address(line)
		// A proxy's link may be an http:// address too.
		if !ok || len(link.SplitConfigURLs(address)) > 0 {
			rest.WriteString(line)
			continue
		}
		id, err := c.lists.Subscribe(address)
		if err != nil {
			return out, err
		}
		out.Subscriptions = append(out.Subscriptions, id)
	}
	found, added, err := c.lists.Add(split(strings.Split(subscription.Text(rest.String()), "\n")))
	out.Servers, out.Known = added, found-added
	c.first()
	for _, id := range out.Subscriptions {
		c.Refresh(id)
	}
	c.tell()
	return out, err
}

// first has a connection that waits for a server to be chosen look again: the
// first servers there are have one chosen among them.
func (c *Client) first() {
	if c.server.Load() == nil && c.up.Load() == nil {
		c.woken.Send()
	}
}

// split takes the links out of lines: two of them may be on one, run together.
func split(lines []string) (links []string) {
	for _, l := range lines {
		links = append(links, link.SplitConfigURLs(strings.TrimSpace(l))...)
	}
	return links
}

// Choose makes a server the one to be connected to; with no key, the fastest one
// of the list. A connection there is moves to it.
func (c *Client) Choose(list, key string) error {
	before := c.lists.Chosen()
	ok, err := c.lists.Choose(list, key)
	if !ok || err != nil {
		return err
	}
	c.tell()
	if c.wanted() && c.lists.Chosen() != before {
		c.Connect()
	}
	return nil
}

// Remove removes a list with its servers. Auto goes on in the others it takes for
// one with it, and if it has picked one of the removed servers, that one is left.
func (c *Client) Remove(list string) error {
	defer c.tell()
	was, chosen := c.usesAPick(), c.lists.Chosen()
	rest := slices.DeleteFunc(c.pool(list), func(id string) bool { return id == list })
	c.StopTest(list)
	err := c.lists.Remove(list)
	c.mu.Lock()
	maps.DeleteFunc(c.asked, func(s source, _ bool) bool { return s.list == list })
	c.mu.Unlock()
	if chosen == (lists.Choice{List: list}) && len(rest) > 0 {
		_, chose := c.lists.Choose(rest[0], "")
		err = errors.Join(err, chose)
	}
	if was && !c.usesAPick() {
		go c.goOver("removed with its list")
	}
	return err
}

// Star marks a server for the user, or takes the mark away.
func (c *Client) Star(list, key string, on bool) error {
	defer c.tell()
	c.lists.Note(list, key, func(k *lists.Known) { k.Starred = on })
	return c.lists.Save(list)
}

// RemoveDead removes the servers of a list that have not answered.
func (c *Client) RemoveDead(list string) error {
	defer c.tell()
	return c.lists.RemoveDead(list)
}

func (c *Client) RemoveServer(key string) error {
	defer c.tell()
	return c.lists.RemoveServer(key)
}

// tell has the app show the lists anew. A test has news several times a second:
// they are told a few at once.
func (c *Client) tell() {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.telling {
		return
	}
	c.telling = true
	time.AfterFunc(200*time.Millisecond, func() {
		c.mu.Lock()
		c.telling = false
		c.mu.Unlock()
		c.app.Changed()
	})
}

// save says in the log what could not be written to the disk.
func (c *Client) save(err error) {
	if err != nil {
		c.phone.Log("error", "the lists of servers: %v", err)
	}
}
