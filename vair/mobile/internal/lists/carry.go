package lists

import (
	"cmp"
	"crypto/rand"
	"errors"
	"slices"
	"strings"
	"time"

	"vair/internal/subscription"
)

// Carried is what goes to another phone of a list. What was measured does not: it
// is of the network it was measured in.
type Carried struct {
	ID      string            `json:"id"` // in the file alone: a list has another one on every phone
	Name    string            `json:"name,omitempty"`
	Address string            `json:"address,omitempty"`
	About   subscription.Meta `json:"about,omitzero"`
	Updated time.Time         `json:"updated,omitzero"`
	Servers []CarriedServer   `json:"servers,omitempty"`
}

type CarriedServer struct {
	Link    string `json:"link"`
	Starred bool   `json:"starred,omitempty"`
}

// Carry gives all there is, and which server is chosen.
func (l *Lists) Carry() ([]Carried, Choice) {
	l.mu.Lock()
	defer l.mu.Unlock()
	var out []Carried
	for _, x := range l.lists {
		c := Carried{ID: x.ID, Name: x.Name, Address: x.Address, About: x.About, Updated: x.Updated}
		for _, s := range x.servers {
			c.Servers = append(c.Servers, CarriedServer{s.Link, s.Starred})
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
			if l.subscribed(c.Address) == nil {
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

func (l *Lists) subscribed(address string) *List {
	for _, x := range l.lists {
		if x.ID != Own && x.Address == address {
			return x
		}
	}
	return nil
}

// Bring adds what was carried to what is here, and takes nothing away. A
// subscription that is here already keeps the servers it has: they are its own
// newer ones, or as new. The choice is taken when there is none.
func (l *Lists) Bring(carried []Carried, chosen Choice) (err error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, c := range carried {
		x := l.find(Own)
		if c.ID != Own {
			if !subscription.IsURL(c.Address) {
				continue
			}
			if x = l.subscribed(c.Address); x == nil {
				x = &List{ID: strings.ToLower(rand.Text()), Address: c.Address, About: c.About, Updated: c.Updated}
				l.lists = append(l.lists, x)
			}
			x.Name = cmp.Or(x.Name, c.Name)
		}
		full := x.ID != Own && len(x.servers) > 0
		at := map[string]int{}
		servers := slices.Clone(x.servers)
		for i, s := range servers {
			at[s.Key] = i
		}
		for _, it := range c.Servers {
			s := Read(it.Link)
			i, here := at[s.Key]
			if !here {
				if full || len(servers) >= atMost {
					continue
				}
				i = len(servers)
				at[s.Key], servers = i, append(servers, s)
			}
			servers[i].Starred = servers[i].Starred || it.Starred
		}
		x.servers = servers
		err = errors.Join(err, l.saveServers(x))
		if l.chosen == (Choice{}) && c.ID == chosen.List && !l.choose(x.ID, chosen.Key) {
			l.choose(x.ID, "") // its subscription does not have it any more
		}
	}
	return errors.Join(err, l.save())
}

// Same says which of the lists here is which of the carried ones, by their IDs.
func (l *Lists) Same(carried []Carried) map[string]string {
	l.mu.Lock()
	defer l.mu.Unlock()
	ids := map[string]string{Own: Own}
	for _, c := range carried {
		if x := l.subscribed(c.Address); x != nil && c.ID != Own {
			ids[c.ID] = x.ID
		}
	}
	return ids
}
