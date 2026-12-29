package client

import (
	"encoding/json"
	"slices"
	"strings"
	"time"

	"vair/internal/subscription"
	"vair/mobile/internal/check"
	"vair/mobile/internal/lists"
)

// What the window shows, in JSON: the app's bindings carry text and numbers. The
// links and the addresses are secrets, and are given out one at a time, when the
// user copies one.

type listView struct {
	ID      string `json:"id"`
	Title   string `json:"title"` // none for the user's own list
	Site    string `json:"site,omitempty"`
	Own     bool   `json:"own"`
	Servers int    `json:"servers"`
	Fastest bool   `json:"fastest"` // Connect picks the fastest one of it
	Loading bool   `json:"loading"`
	Testing bool   `json:"testing"`
	Step    string `json:"step,omitempty"` // of the test (test.go), and how far it is
	Done    int64  `json:"done,omitempty"`
	Of      int    `json:"of,omitempty"`
	Dead    int    `json:"dead,omitempty"` // servers RemoveDead would remove
	Pool    int    `json:"pool"`           // servers Auto picks from here, and the lists they are in
	Pools   int    `json:"pools"`
	Hidden  int    `json:"hidden,omitempty"`  // servers the exclusions hide
	Sources int    `json:"sources,omitempty"` // of a subscription
	Problem string `json:"problem,omitempty"` // why a source did not load, and which one of several
	Whose   string `json:"whose,omitempty"`
	Updated int64  `json:"updated,omitempty"` // Unix time, here and below

	// What a subscription of one source says of itself.
	Used    int64    `json:"used,omitempty"`  // bytes
	Total   int64    `json:"total,omitempty"` // bytes, 0 for no limit
	Expires int64    `json:"expires,omitempty"`
	Notes   []string `json:"notes,omitempty"`
}

type serverView struct {
	Key      string `json:"key"`
	Name     string `json:"name"`           // without the flag
	Flag     string `json:"flag,omitempty"` // of the country the name begins with
	Protocol string `json:"protocol"`
	Network  string `json:"network,omitempty"`
	Security string `json:"security,omitempty"`
	Open     bool   `json:"open,omitempty"` // it encrypts nothing
	Chosen   bool   `json:"chosen"`
	Tested   bool   `json:"tested"`
	Ms       int64  `json:"ms,omitempty"` // 0 for no answer
	Problem  string `json:"problem,omitempty"`
	Broken   bool   `json:"broken"` // no engine takes it; Problem says why

	Starred  bool              `json:"starred,omitempty"`
	At       int64             `json:"at,omitempty"`   // when it was tested
	Past     []int64           `json:"past,omitempty"` // the Ms of the last times
	Speed    float64           `json:"speed,omitempty"`
	Exit     *check.Exit       `json:"exit,omitempty"`
	Services map[string]string `json:"services,omitempty"`
}

// Lists are the lists, without their servers.
func (c *Client) Lists() string {
	all, counts := c.lists.All()
	chosen := c.lists.Chosen()
	out := make([]listView, len(all))
	size := map[string]int{}
	for i, l := range all {
		size[l.ID] = counts[i]
	}
	inUse := c.pool(chosen.List)
	c.mu.Lock()
	defer c.mu.Unlock()
	for i, l := range all {
		w, about := c.busy[l.ID], l.About()
		v := listView{
			ID: l.ID, Own: l.ID == lists.Own, Servers: counts[i], Sources: len(l.Sources),
			Fastest: chosen.Key == "" && slices.Contains(inUse, l.ID),
			Loading: w.loading, Testing: w.testing != nil, Updated: unix(l.Updated()),
			Dead: c.lists.Dead(l.ID),
			Used: about.Upload + about.Download, Total: about.Total, Expires: about.Expire, Notes: about.Notes,
		}
		if len(l.Exclude.Rules) > 0 && !l.Exclude.Off {
			_, v.Hidden = c.lists.Unfiltered(l.ID)
		}
		if s, ok := l.Problem(); ok {
			v.Problem = s.Problem
			if len(l.Sources) > 1 {
				v.Whose = sourceTitle(s)
			}
		}
		if w.progress != nil {
			v.Step, v.Done, v.Of = w.progress.step, w.progress.done.Load(), w.progress.of
		}
		pool := c.pool(l.ID)
		v.Pools = len(pool)
		for _, id := range pool {
			v.Pool += size[id]
		}
		if !v.Own {
			v.Title = listTitle(l)
			if len(l.Sources) == 1 {
				v.Site = subscription.ForLog(l.Sources[0].Address)
			}
		}
		out[i] = v
	}
	return text(out)
}

func listTitle(l lists.List) string {
	if l.Name == "" && len(l.Sources) > 0 {
		return sourceTitle(l.Sources[0])
	}
	return l.Title()
}

func sourceTitle(s lists.Source) string {
	if s.Address == VairList {
		return "Vair"
	}
	return s.Title()
}

func unix(t time.Time) int64 {
	if t.IsZero() {
		return 0
	}
	return t.Unix()
}

// Servers are the servers of a list in the order the user has chosen (order.go).
func (c *Client) Servers(list string) string { return text(c.inOrder(list)) }

func show(s lists.Server) serverView {
	v := serverView{Key: s.Key, Protocol: s.Protocol, Network: s.Network, Security: s.Security, Open: s.Open,
		Tested: !s.Tested.IsZero(), Ms: s.Ms, Problem: s.Problem, Starred: s.Starred, At: unix(s.Tested), Past: s.Past,
		Speed: s.Speed, Exit: s.Exit, Services: s.Services}
	v.Flag, v.Name = flag(s.Name)
	if v.Security == "none" || v.Security == v.Protocol {
		v.Security = ""
	}
	if s.Broken != "" {
		v.Broken, v.Problem = true, s.Broken
	}
	return v
}

// flag takes the first flag out of a server's name: the window has a place for
// it. A name that is nothing but a flag is the country's code.
func flag(name string) (flag, rest string) {
	const a, z = '\U0001F1E6', '\U0001F1FF'
	letters := []rune(name)
	for i := 0; i+1 < len(letters); i++ {
		one, two := letters[i], letters[i+1]
		if one < a || one > z || two < a || two > z {
			continue
		}
		rest = strings.Join(strings.Fields(string(letters[:i])+" "+string(letters[i+2:])), " ")
		if rest == "" {
			rest = string([]rune{one - a + 'A', two - a + 'A'})
		}
		return string(letters[i : i+2]), rest
	}
	return "", name
}

// Chosen is the server that Connect connects to, and "" for the fastest one of a
// list or for nothing chosen.
func (c *Client) Chosen() string {
	if l := c.lists.Chosen().Link; l != "" {
		return text(show(lists.Read(l)))
	}
	return ""
}

// Ready says whether there is anything to connect to.
func (c *Client) Ready() bool { return c.lists.Chosen().List != "" }

// Link is the link of a server, for the user to copy.
func (c *Client) Link(list, key string) string {
	for _, s := range c.lists.Servers(list) {
		if s.Key == key {
			return s.Link
		}
	}
	return ""
}

func text(what any) string {
	out, err := json.Marshal(what)
	if err != nil {
		return "[]"
	}
	return string(out)
}
