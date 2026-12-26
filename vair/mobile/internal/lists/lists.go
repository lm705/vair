// Package lists is what the user has: servers added one by one, and
// subscriptions with the servers they gave. It keeps them on the phone's disk
// (store.go) and asks nothing of the network.
package lists

import (
	"cmp"
	"errors"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"vair/internal/link"
	"vair/mobile/internal/check"
	"vair/mobile/internal/server"
)

// Own is the list of the servers added one by one. It is always there.
const Own = "own"

// atMost is how many servers of one list are kept.
const atMost = 10000

// List is a list of servers. All of them but Own are subscriptions, of one source
// or several.
type List struct {
	ID      string     `json:"id"`
	Name    string     `json:"name,omitempty"`    // the user's; Title says what to show
	Sources []Source   `json:"sources,omitempty"` // in the order their servers are in
	Refresh Refresh    `json:"refresh,omitzero"`
	Exclude Exclusions `json:"exclude,omitzero"`

	servers []Server // the hidden ones too: Servers gives those that are shown
}

// Server is a server of a list.
type Server struct {
	Link string `json:"link"`
	From []int  `json:"from,omitempty"` // the sources that have it; none in Own
	Known

	// What the link says.
	Key      string `json:"-"` // which server it is, whatever it is called
	Name     string `json:"-"`
	Protocol string `json:"-"`
	Host     string `json:"-"`
	Network  string `json:"-"` // the transport under it
	Security string `json:"-"` // what encrypts it: "none", "tls", "reality", or a cipher
	Open     bool   `json:"-"` // it encrypts nothing: whoever carries the traffic can read it
	Broken   string `json:"-"` // why no engine takes it
}

// Known is what is known of a server besides its link: what the checks have said,
// and the user's star. It stays with a server when its subscription is loaded
// anew.
type Known struct {
	Tested  time.Time `json:"tested,omitzero"`   // when it was last measured
	Ms      int64     `json:"ms,omitempty"`      // how long it took to answer, 0 for no answer
	Problem string    `json:"problem,omitempty"` // why there was none
	Past    []int64   `json:"past,omitempty"`    // the Ms of the last times, the latest at the end

	Speed    float64           `json:"speed,omitempty"` // megabits a second, 0 for not known
	Exit     *check.Exit       `json:"exit,omitempty"`
	Services map[string]string `json:"services,omitempty"` // what each has said (check.Open…)

	Starred bool `json:"starred,omitempty"`
}

// pastMost is how many of the last measurements are kept.
const pastMost = 20

// dead says that a server is of no use as far as is known.
func (s Server) dead() bool { return s.Broken != "" || !s.Tested.IsZero() && s.Ms == 0 }

// Placed is a server and the list it is in.
type Placed struct {
	Server
	List string
}

// Choice is what Connect connects to: a server, or with no Key the fastest one
// of the list. The link stays with it, because a subscription may drop a server
// the phone is connected to.
type Choice struct {
	List string `json:"list,omitempty"`
	Key  string `json:"key,omitempty"`
	Link string `json:"link,omitempty"`
}

// Lists are all of them.
type Lists struct {
	dir string

	mu     sync.Mutex
	lists  []*List // Own first, then the subscriptions in the order they were added
	chosen Choice
	order  string // the servers are shown in; what there is to choose from the client says
}

// Read is a server as its link says. What the window shows of it is no longer than
// a window has use for.
func Read(raw string) Server {
	s := read(raw)
	for _, text := range []*string{&s.Name, &s.Host, &s.Network, &s.Security, &s.Broken} {
		*text = link.CutText(*text, 300)
	}
	return s
}

func read(raw string) Server {
	s := Server{Link: raw, Key: strconv.FormatUint(uint64(link.DedupHash(raw)), 36)}
	n, err := server.Parse(raw)
	if err != nil {
		s.Name, s.Protocol, s.Broken = link.BrokenName(raw), link.SchemeProtocol(raw), err.Error()
		return s
	}
	s.Name, s.Protocol, s.Host = n.Name, string(n.Kind), n.Host
	s.Network, s.Security = link.ShownNetwork(n.Network), strings.ToLower(n.Security)
	s.Open = !server.Encrypts(n)
	if n.SS != nil && n.SS.IsSS2022 {
		s.Protocol = "ss2022" // a protocol of its own to the user, as on the desktop
	}
	if strings.TrimSpace(s.Name) == "" {
		s.Name = link.HostPort(n.Host, n.Port)
	}
	return s
}

func (l *Lists) find(id string) *List {
	for _, x := range l.lists {
		if x.ID == id {
			return x
		}
	}
	return nil
}

// All are the lists, and how many servers each has.
func (l *Lists) All() (lists []List, counts []int) {
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, x := range l.lists {
		n := 0
		for range x.shown() {
			n++
		}
		lists, counts = append(lists, *x), append(counts, n)
	}
	return lists, counts
}

// Get is one list.
func (l *Lists) Get(id string) (List, bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if x := l.find(id); x != nil {
		return *x, true
	}
	return List{}, false
}

// Servers are the servers of a list, without the hidden ones: neither the window,
// nor Auto, nor a test has anything to do with those.
func (l *Lists) Servers(id string) []Server {
	l.mu.Lock()
	defer l.mu.Unlock()
	if x := l.find(id); x != nil {
		return slices.Collect(x.shown())
	}
	return nil
}

// Ranked are the servers of some lists that can be connected to, the likeliest
// first: the ones that answered, the fastest of them ahead, the ones not tested,
// and the ones that did not answer, beginning with who was asked the longest ago.
// Which is the fastest the round trip says, or with bySpeed the speed, where it
// is known. A server of two lists is there once.
func (l *Lists) Ranked(bySpeed bool, ids ...string) []Placed {
	var out []Placed
	seen := map[string]bool{}
	for _, id := range ids {
		for _, s := range l.Servers(id) {
			if s.Broken == "" && !seen[s.Key] {
				seen[s.Key] = true
				out = append(out, Placed{s, id})
			}
		}
	}
	group := func(s Placed) int {
		switch {
		case s.Ms > 0:
			return 0
		case s.Tested.IsZero():
			return 1
		}
		return 2
	}
	slices.SortStableFunc(out, func(a, b Placed) int {
		if c := cmp.Compare(group(a), group(b)); c != 0 {
			return c
		}
		if a.Ms == 0 {
			return a.Tested.Compare(b.Tested)
		}
		if c := cmp.Compare(b.Speed, a.Speed); bySpeed && c != 0 {
			return c
		}
		return cmp.Compare(a.Ms, b.Ms)
	})
	return out
}

// Add puts the servers of links into the user's own list and says how many
// there were, and how many of them are new.
func (l *Lists) Add(links []string) (found, added int, err error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	own := l.find(Own)
	have := map[string]bool{}
	for _, s := range own.servers {
		have[s.Key] = true
	}
	first := ""
	servers := own.servers
	for _, raw := range links {
		s := Read(raw)
		found++
		if first == "" && s.Broken == "" {
			first = s.Key
		}
		if have[s.Key] || len(servers) >= atMost {
			continue
		}
		have[s.Key] = true
		servers = append(servers, s)
		added++
	}
	if added == 0 {
		return found, 0, nil
	}
	own.servers = servers
	if l.chosen == (Choice{}) && first != "" {
		l.choose(Own, first)
	}
	return found, added, errors.Join(l.saveServers(own), l.save())
}

// Measured notes how long a server took to answer, or why it did not. It is
// written to the disk by Save, once for a whole test.
func (l *Lists) Measured(id, key string, ms int64, problem string, now time.Time) {
	l.Note(id, key, func(k *Known) {
		k.Tested, k.Ms, k.Problem = now, ms, problem
		k.Past = append(slices.Clone(k.Past), ms) // the old one may be read by who was given it
		k.Past = k.Past[max(0, len(k.Past)-pastMost):]
	})
}

// Note changes what is known of a server, if it is still there.
func (l *Lists) Note(id, key string, change func(*Known)) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if x := l.find(id); x != nil {
		for i := range x.servers {
			if x.servers[i].Key == key {
				change(&x.servers[i].Known)
				return
			}
		}
	}
}

// Save writes a list's servers to the disk, with what was measured.
func (l *Lists) Save(id string) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if x := l.find(id); x != nil {
		return l.saveServers(x)
	}
	return nil
}

// Rename gives a subscription a name of the user's, or with none its own back.
func (l *Lists) Rename(id, name string) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	x := l.find(id)
	if x == nil || id == Own {
		return nil
	}
	x.Name = strings.TrimSpace(name)
	return l.save()
}

// Remove removes a subscription with its servers. The user's own list is only
// emptied.
func (l *Lists) Remove(id string) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	x := l.find(id)
	if x == nil {
		return nil
	}
	if l.chosen.List == id {
		l.chosen = Choice{}
	}
	x.servers = nil
	if id != Own {
		l.lists = slices.DeleteFunc(l.lists, func(y *List) bool { return y == x })
	}
	return errors.Join(l.save(), l.removeServers(id))
}

// ErrThere is that a server is in the user's own list already.
var ErrThere = errors.New("this server is in the list already")

// Edit puts another link in the place of a server's. A subscription would bring the
// old one back, so a changed server of one is added to the user's own list. The
// choice goes with it. What was measured stays when only the name is another one;
// false is that the server is not there any more.
func (l *Lists) Edit(id, key, raw string, renamed bool) (Placed, bool, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	x, own := l.find(id), l.find(Own)
	if x == nil {
		return Placed{}, false, nil
	}
	at := slices.IndexFunc(x.servers, func(s Server) bool { return s.Key == key })
	if at < 0 {
		return Placed{}, false, nil
	}
	now, was := Read(raw), x.servers[at]
	if i := slices.IndexFunc(own.servers, func(s Server) bool { return s.Key == now.Key }); i >= 0 && (x != own || i != at) {
		return Placed{}, false, ErrThere
	}
	now.Starred = was.Starred
	if renamed {
		now.Known = was.Known
	}
	if own.servers = slices.Clone(own.servers); x == own {
		own.servers[at] = now
	} else {
		own.servers = append(own.servers, now)
	}
	if l.chosen.List == id && l.chosen.Key == key {
		l.choose(Own, now.Key)
	}
	return Placed{now, Own}, true, errors.Join(l.saveServers(own), l.save())
}

// RemoveServer removes a server of the user's own list. A subscription would
// bring it back.
func (l *Lists) RemoveServer(key string) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	own := l.find(Own)
	own.servers = slices.DeleteFunc(slices.Clone(own.servers), func(s Server) bool { return s.Key == key })
	if l.chosen.List == Own && l.chosen.Key == key {
		l.chosen = Choice{}
	}
	return errors.Join(l.saveServers(own), l.save())
}

// spared is a server that RemoveDead leaves: the user wants it all the same.
// Caller holds l.mu.
func (l *Lists) spared(id string, s Server) bool {
	return s.Starred || l.chosen.List == id && l.chosen.Key == s.Key
}

// Dead is how many servers RemoveDead would remove.
func (l *Lists) Dead(id string) (n int) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if x := l.find(id); x != nil {
		for s := range x.shown() {
			if s.dead() && !l.spared(id, s) {
				n++
			}
		}
	}
	return n
}

// RemoveDead removes the servers of a list that did not answer the last time and
// the ones no engine takes, but for a starred one and the chosen one. Those of a
// subscription are back when it is loaded anew, if it still has them.
func (l *Lists) RemoveDead(id string) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	x := l.find(id)
	if x == nil {
		return nil
	}
	shows := x.shows()
	x.servers = slices.DeleteFunc(slices.Clone(x.servers), func(s Server) bool { return shows(s) && s.dead() && !l.spared(id, s) })
	return l.saveServers(x)
}

// Choose makes a server the one Connect connects to; with no key, the fastest
// one of the list. False when there is no such server.
func (l *Lists) Choose(id, key string) (bool, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if !l.choose(id, key) {
		return false, nil
	}
	return true, l.save()
}

func (l *Lists) choose(id, key string) bool {
	x := l.find(id)
	if x == nil {
		return false
	}
	if key == "" {
		l.chosen = Choice{List: id}
		return true
	}
	for _, s := range x.servers {
		if s.Key == key {
			l.chosen = Choice{List: id, Key: key, Link: s.Link}
			return true
		}
	}
	return false
}

// Chosen is what Connect connects to, the zero Choice for nothing.
func (l *Lists) Chosen() Choice {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.chosen
}

// Order is how the user wants the servers of a list to be shown, and SetOrder
// keeps it.
func (l *Lists) Order() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.order
}

func (l *Lists) SetOrder(by string) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.order = by
	return l.save()
}
