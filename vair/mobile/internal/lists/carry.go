package lists

import (
	"cmp"
	"crypto/rand"
	"errors"
	"slices"
	"strings"
	"time"
)

// Carried is what goes to another phone of a list. What was measured does not: it
// is of the network it was measured in.
type Carried struct {
	ID      string          `json:"id"` // in the file alone: a list has another one on every phone
	Name    string          `json:"name,omitempty"`
	Sources []Source        `json:"sources,omitempty"`
	Refresh Refresh         `json:"refresh,omitzero"`
	Exclude Exclusions      `json:"exclude,omitzero"`
	Servers []CarriedServer `json:"servers,omitempty"`
	Old
}

type CarriedServer struct {
	Link    string `json:"link"`
	From    []int  `json:"from,omitempty"` // as Server has it; none in a file from before 0.10
	Starred bool   `json:"starred,omitempty"`
}

// sources are the ones a carried list may be loaded from.
func (c Carried) sources() (out []Source) {
	if c.ID == Own {
		return nil
	}
	for _, s := range c.Old.sources(c.Sources) {
		var ok bool
		if s.Address, ok = Address(s.Address); ok {
			out = append(out, s)
		}
	}
	return out
}

// Carry gives all there is, and which server is chosen.
func (l *Lists) Carry() ([]Carried, Choice) {
	l.mu.Lock()
	defer l.mu.Unlock()
	var out []Carried
	for _, x := range l.lists {
		c := Carried{ID: x.ID, Name: x.Name, Refresh: x.Refresh, Exclude: x.Exclude}
		for _, s := range x.Sources {
			s.Tried, s.Problem = time.Time{}, ""
			c.Sources = append(c.Sources, s)
		}
		if len(x.Sources) > 0 { // a Vair from before 0.10 takes the first, and would pass over a list without one
			c.Old = Old{x.Sources[0].Address, x.Sources[0].About, x.Sources[0].Updated}
		}
		for _, s := range x.servers {
			c.Servers = append(c.Servers, CarriedServer{s.Link, s.From, s.Starred})
		}
		out = append(out, c)
	}
	return out, l.chosen
}

// News says how much of what was carried is not here yet.
func (l *Lists) News(carried []Carried) (servers, subscriptions int) {
	l.mu.Lock()
	defer l.mu.Unlock()
	have := map[string]bool{}
	for _, s := range l.find(Own).servers {
		have[s.Key] = true
	}
	for _, c := range carried {
		if c.ID != Own {
			if l.here(c) == nil {
				subscriptions++
			}
			continue
		}
		for _, s := range c.Servers {
			if k := Read(s.Link).Key; !have[k] {
				have[k] = true
				servers++
			}
		}
	}
	return servers, subscriptions
}

// here is the list that a carried one is: the first with a source of its. Nil when
// there is none.
func (l *Lists) here(c Carried) *List {
	if c.ID == Own {
		return l.find(Own)
	}
	for _, s := range c.sources() {
		for _, x := range l.lists {
			if x.at(s.Address) >= 0 {
				return x
			}
		}
	}
	return nil
}

// Bring adds what was carried to what is here, and takes nothing away. A source
// that is here already keeps the servers it has: they are its own newer ones, or as
// new. The choice is taken when there is none, and so is what the user has set for
// a list.
func (l *Lists) Bring(carried []Carried, chosen Choice) (err error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, c := range carried {
		x := l.here(c)
		if x == nil {
			if len(c.sources()) == 0 {
				continue
			}
			x = &List{ID: strings.ToLower(rand.Text())}
			l.lists = append(l.lists, x)
		}
		if x.ID != Own {
			x.Name = cmp.Or(x.Name, c.Name)
			if x.Refresh == (Refresh{}) {
				x.Refresh = c.Refresh.within()
			}
		}
		if len(x.Exclude.Rules) == 0 {
			x.Exclude = c.Exclude
		}
		x.bring(c)
		err = errors.Join(err, l.saveServers(x))
		if l.chosen == (Choice{}) && c.ID == chosen.List && !l.choose(x.ID, chosen.Key) {
			l.choose(x.ID, "") // its subscription does not have it any more
		}
	}
	return errors.Join(err, l.save())
}

// bring adds the sources and the servers of a carried list.
func (x *List) bring(c Carried) {
	full := map[int]bool{} // the sources here that have servers of their own
	for _, s := range x.servers {
		for _, id := range s.From {
			full[id] = true
		}
	}
	ids := map[int]int{} // of the sources that are to have the carried servers, here by there
	sources := c.sources()
	for _, s := range sources {
		there := s.ID
		if i := x.at(s.Address); i >= 0 {
			s.ID = x.Sources[i].ID
		} else {
			s.ID = x.add(s)
		}
		if !full[s.ID] {
			ids[there] = s.ID
		}
	}
	at := map[string]int{}
	servers := slices.Clone(x.servers)
	for i, s := range servers {
		at[s.Key] = i
	}
	for _, it := range c.Servers {
		if it.From == nil && len(sources) > 0 {
			it.From = []int{sources[0].ID}
		}
		var from []int
		for _, there := range it.From {
			if id := ids[there]; id != 0 {
				from = append(from, id)
			}
		}
		s := Read(it.Link)
		i, have := at[s.Key]
		if !have {
			if x.ID != Own && from == nil || len(servers) >= atMost {
				continue
			}
			i = len(servers)
			at[s.Key], servers = i, append(servers, s)
		}
		servers[i].From = append(slices.Clone(servers[i].From), from...)
		servers[i].Starred = servers[i].Starred || it.Starred
	}
	x.servers = servers
}

// Same says which of the lists here is which of the carried ones, by their IDs.
func (l *Lists) Same(carried []Carried) map[string]string {
	l.mu.Lock()
	defer l.mu.Unlock()
	ids := map[string]string{}
	for _, c := range carried {
		if x := l.here(c); x != nil {
			ids[c.ID] = x.ID
		}
	}
	return ids
}
