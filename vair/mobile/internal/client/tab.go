package client

import (
	"cmp"
	"errors"
	"slices"
	"strings"

	"vair/internal/exclude"
	"vair/internal/subscription"
	"vair/mobile/internal/lists"
)

// The settings of a list, which the window shows as a tab: its name, its sources, how
// it is loaded anew, and the servers left out of it. Each change is in force at once.

type tabView struct {
	Name    string           `json:"name,omitempty"` // the user's
	Usual   string           `json:"usual"`          // what it is called without one
	Loading bool             `json:"loading"`
	Sources []sourceView     `json:"sources"`
	Refresh lists.Refresh    `json:"refresh"`
	Exclude lists.Exclusions `json:"exclude"`
	Hidden  int              `json:"hidden"` // servers the exclusions hide
	Found   foundView        `json:"found"`
}

type sourceView struct {
	ID      int    `json:"id"`
	Title   string `json:"title"`
	Site    string `json:"site"` // without what is a secret of the address
	On      bool   `json:"on"`
	Plain   bool   `json:"plain,omitempty"` // it is asked without encryption
	Servers int    `json:"servers"`
	Problem string `json:"problem,omitempty"`
	Updated int64  `json:"updated,omitempty"`

	// What it says of itself, as in listView.
	Used    int64    `json:"used,omitempty"`
	Total   int64    `json:"total,omitempty"`
	Expires int64    `json:"expires,omitempty"`
	Notes   []string `json:"notes,omitempty"`
}

// foundView is what there is among the servers to be left out.
type foundView struct {
	Type      []found `json:"type"`
	Transport []found `json:"transport"`
	Security  []found `json:"security"`
}

type found struct {
	Value   string `json:"value"`
	Servers int    `json:"servers"`
}

// Tab is a list with its settings; "" when it is not there any more.
func (c *Client) Tab(list string) string {
	l, ok := c.lists.Get(list)
	if !ok {
		return ""
	}
	servers, hidden := c.lists.Unfiltered(list)
	v := tabView{Name: l.Name, Refresh: l.Refresh, Exclude: l.Exclude, Hidden: hidden, Sources: []sourceView{}}
	l.Name = ""
	v.Usual = listTitle(l)
	c.mu.Lock()
	v.Loading = c.busy[list].loading
	c.mu.Unlock()
	of := c.lists.Given(list)
	for _, s := range l.Sources {
		v.Sources = append(v.Sources, sourceView{
			ID: s.ID, Title: sourceTitle(s), Site: subscription.ForLog(s.Address), On: !s.Off,
			Plain: !strings.HasPrefix(s.Address, "https://"), Servers: of[s.ID], Problem: s.Problem, Updated: unix(s.Updated),
			Used: s.About.Upload + s.About.Download, Total: s.About.Total, Expires: s.About.Expire, Notes: s.About.Notes,
		})
	}
	count := func(column string, of func(lists.Server) string) []found {
		n := map[string]int{}
		for _, s := range servers {
			if value := of(s); value != "" {
				n[strings.ToLower(value)]++
			}
		}
		for _, r := range l.Exclude.Rules { // one that hides nothing now is there to be taken off
			if col, value := exclude.Split(r); col == column {
				n[strings.ToLower(value)] += 0
			}
		}
		out := []found{}
		for value, n := range n {
			out = append(out, found{value, n})
		}
		slices.SortFunc(out, func(a, b found) int {
			return cmp.Or(cmp.Compare(b.Servers, a.Servers), cmp.Compare(a.Value, b.Value))
		})
		return out
	}
	v.Found = foundView{
		Type:      count(exclude.Type, func(s lists.Server) string { return s.Protocol }),
		Transport: count(exclude.Transport, func(s lists.Server) string { return s.Network }),
		Security:  count(exclude.Security, func(s lists.Server) string { return s.Security }),
	}
	return text(v)
}

// Rename gives a list a name of the user's, or with none its own back.
func (c *Client) Rename(list, name string) error {
	defer c.tell()
	return c.lists.Rename(list, name)
}

// AddSource adds a source to a subscription and loads it. The addresses may be
// several, one a line: either each of them is one, or none is added. Those that are
// there already are passed over, unless there are no others.
func (c *Client) AddSource(list, addresses string) error {
	defer c.tell()
	all := slices.DeleteFunc(strings.Split(addresses, "\n"), func(s string) bool { return strings.TrimSpace(s) == "" })
	if len(all) == 0 || slices.ContainsFunc(all, func(s string) bool { return !subscription.IsURL(strings.TrimSpace(s)) }) {
		return lists.ErrNoAddress
	}
	added := false
	for _, address := range all {
		id, err := c.lists.AddSource(list, address)
		if errors.Is(err, lists.ErrSourceThere) {
			continue
		}
		if err != nil {
			return err
		}
		added = true
		c.ask(list, id)
		go c.load(list, false)
	}
	if !added {
		return lists.ErrSourceThere
	}
	return nil
}

// RemoveSource removes a source with the servers no other one has. If Auto has
// picked one of them, it is left.
func (c *Client) RemoveSource(list string, source int) error {
	defer c.tell()
	was := c.usesAPick()
	err := c.lists.RemoveSource(list, source)
	if was && !c.usesAPick() {
		go c.goOver("removed with its source")
	}
	return err
}

// SwitchSource puts a source on, and loads it, or off.
func (c *Client) SwitchSource(list string, source int, on bool) error {
	defer c.tell()
	err := c.lists.SwitchSource(list, source, on)
	if on {
		c.ask(list, source)
		go c.load(list, false)
	} else {
		go c.leaveHidden()
	}
	return err
}

// SetRefresh keeps how a list is loaded anew, and loads it if it is due by that.
func (c *Client) SetRefresh(list string, how lists.Refresh) error {
	defer c.tell()
	err := c.lists.SetRefresh(list, how)
	if c.up.Load() != nil {
		go c.refreshDue()
	}
	return err
}

// Exclude keeps which servers are left out of a list.
func (c *Client) Exclude(list string, which lists.Exclusions) error {
	defer c.tell()
	defer func() { go c.leaveHidden() }()
	return c.lists.SetExclusions(list, which)
}

// Address is the address of a source, for the user to copy.
func (c *Client) Address(list string, source int) string {
	l, _ := c.lists.Get(list)
	for _, s := range l.Sources {
		if s.ID == source {
			return s.Address
		}
	}
	return ""
}
