package lists

import (
	"crypto/rand"
	"errors"
	"slices"
	"strconv"
	"strings"
	"time"

	"vair/internal/subscription"
)

// Source is where servers of a list come from: an address, and how it went the
// last time it was asked.
type Source struct {
	ID      int               `json:"n,omitempty"` // in its list; the servers say which sources have them
	Address string            `json:"address,omitempty"`
	Off     bool              `json:"off,omitempty"`     // it is not asked, and its servers are hidden
	About   subscription.Meta `json:"about,omitzero"`    // what it says of itself
	Updated time.Time         `json:"updated,omitzero"`  // when it was last loaded
	Tried   time.Time         `json:"tried,omitzero"`    // when it was last asked, loaded or not
	Problem string            `json:"problem,omitempty"` // why it did not load the last time
}

// Refresh is how a list is loaded anew by itself.
type Refresh struct {
	Off     bool   `json:"off,omitempty"`
	Minutes int    `json:"minutes,omitempty"` // 0 is as often as each source says of itself
	Test    string `json:"test,omitempty"`    // what is measured of its servers afterwards
}

// What Test may be, besides nothing.
const (
	TestDelay = "delay"
	TestSpeed = "speed"
)

// How often a source is asked when neither the user nor it says, the limits of what
// either may say, and how soon one that did not load is asked again.
const (
	usual    = 24 * time.Hour
	oftenest = 15 * time.Minute // for the user
	hourly   = time.Hour        // for a source
	seldom   = 7 * 24 * time.Hour
	retry    = time.Hour
)

// every is how often a source is asked.
func (l List) every(s Source) time.Duration {
	if l.Refresh.Minutes > 0 {
		return time.Duration(l.Refresh.Minutes) * time.Minute
	}
	if hours, err := strconv.ParseFloat(strings.TrimSpace(s.About.UpdateInterval), 64); err == nil && hours > 0 {
		return min(max(time.Duration(hours*float64(time.Hour)), hourly), seldom)
	}
	return usual
}

// Wait says how long it is until a source is to be asked by itself, 0 when its time
// has come. False when it is not to be.
func (l List) Wait(s Source, now time.Time) (time.Duration, bool) {
	if s.Off || l.Refresh.Off {
		return 0, false
	}
	every := l.every(s)
	return max(left(s.Updated, every, now), left(s.Tried, min(every, retry), now)), true
}

// left is how much of a time since then is left. A then to come is of a clock that
// has been put back: nothing is.
func left(then time.Time, long time.Duration, now time.Time) time.Duration {
	if then.After(now) {
		return 0
	}
	return max(0, long-now.Sub(then))
}

// Subscribe adds a subscription, and returns its list: the one there is when
// the address is not new.
func (l *Lists) Subscribe(address string) (id string, err error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, x := range l.lists {
		if x.at(address) >= 0 {
			return x.ID, nil
		}
	}
	x := &List{ID: strings.ToLower(rand.Text()), Sources: []Source{{ID: 1, Address: address}}}
	l.lists = append(l.lists, x)
	if l.chosen == (Choice{}) {
		l.choose(x.ID, "")
	}
	return x.ID, l.save()
}

// Address reads the address of a source, and says whether it is one. A phone's
// keyboard begins it with a capital letter.
func Address(text string) (string, bool) {
	text = strings.TrimSpace(text)
	if i := strings.Index(text, "://"); i > 0 {
		text = strings.ToLower(text[:i]) + text[i:]
	}
	return text, subscription.IsURL(text)
}

var (
	ErrSourceThere = errors.New("this address is in the list already")
	ErrNoAddress   = errors.New("the address of a source begins with https://")
	ErrLastSource  = errors.New("a subscription has one source at the least")
)

// AddSource adds a source to a subscription, and returns its ID.
func (l *Lists) AddSource(id, address string) (source int, err error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	address, ok := Address(address)
	x := l.find(id)
	switch {
	case x == nil || id == Own:
		return 0, nil
	case !ok:
		return 0, ErrNoAddress
	case x.at(address) >= 0:
		return 0, ErrSourceThere
	}
	source = x.add(Source{Address: address})
	return source, l.save()
}

// RemoveSource removes a source, and the servers that no other one has.
func (l *Lists) RemoveSource(id string, source int) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	x := l.find(id)
	if x == nil || x.source(source) < 0 {
		return nil
	}
	if len(x.Sources) == 1 {
		return ErrLastSource
	}
	x.Sources = slices.DeleteFunc(slices.Clone(x.Sources), func(s Source) bool { return s.ID == source })
	x.gather(0, nil)
	return errors.Join(l.saveServers(x), l.save())
}

// SwitchSource puts a source on or off. The servers of one that is off are kept.
func (l *Lists) SwitchSource(id string, source int, on bool) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	x := l.find(id)
	if x == nil {
		return nil
	}
	x.change(source, func(s *Source) { s.Off = !on })
	return l.save()
}

// SetRefresh keeps how a list is loaded anew.
func (l *Lists) SetRefresh(id string, now Refresh) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	x := l.find(id)
	if x == nil {
		return nil
	}
	x.Refresh = now.within()
	return l.save()
}

// within is the nearest to it that may be.
func (r Refresh) within() Refresh {
	if r.Minutes = max(r.Minutes, 0); r.Minutes > 0 {
		r.Minutes = min(max(r.Minutes, int(oftenest/time.Minute)), int(seldom/time.Minute))
	}
	if r.Test != TestDelay && r.Test != TestSpeed {
		r.Test = ""
	}
	return r
}

// Loaded puts what a source gave in place of its servers. One that was there before
// keeps what was measured. False when the source is not there any more.
//
// The times are kept by the calendar, as the file has them (Round). Go's own clock,
// which time.Now adds, stands still while the phone sleeps: by it a list that is to be
// loaded every day would be loaded after a day of the phone awake.
func (l *Lists) Loaded(id string, source int, links []string, about *subscription.Meta, now time.Time) (bool, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	x := l.find(id)
	if x == nil || x.source(source) < 0 {
		return false, nil
	}
	now = now.Round(0)
	x.change(source, func(s *Source) {
		s.Updated, s.Tried, s.Problem, s.About = now, now, "", subscription.Meta{}
		if about != nil {
			s.About = *about
			s.About.URL = "" // it is Address
		}
	})
	x.gather(source, links)
	l.follow(x)
	return true, errors.Join(l.saveServers(x), l.save())
}

// NotLoaded notes why a source did not load. Its servers stay.
func (l *Lists) NotLoaded(id string, source int, why string, now time.Time) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	x := l.find(id)
	if x == nil {
		return nil
	}
	x.change(source, func(s *Source) { s.Problem, s.Tried = why, now.Round(0) })
	return l.save()
}

// follow keeps the chosen server chosen in a list just loaded. Panels change
// addresses and keys and leave the names: with the server itself gone, the only
// one of the same name is it. Otherwise the choice stays, with the link it was
// made with.
func (l *Lists) follow(x *List) {
	if l.chosen.List != x.ID || l.chosen.Key == "" {
		return
	}
	name := Read(l.chosen.Link).Name
	shows := x.shows()
	var same []Server
	for _, s := range x.servers {
		if s.Key == l.chosen.Key {
			l.chosen.Link = s.Link
			return
		}
		if s.Name == name && s.Broken == "" && shows(s) {
			same = append(same, s)
		}
	}
	if len(same) == 1 {
		l.chosen.Key, l.chosen.Link = same[0].Key, same[0].Link
	}
}

// source and at find a source by its ID and by its address, -1 for none.
func (x *List) source(id int) int {
	return slices.IndexFunc(x.Sources, func(s Source) bool { return s.ID == id })
}

func (x *List) at(address string) int {
	return slices.IndexFunc(x.Sources, func(s Source) bool { return s.Address == address })
}

// add puts a source after the others, and returns the ID it has given it.
func (x *List) add(s Source) int {
	s.ID = 1
	for _, y := range x.Sources {
		s.ID = max(s.ID, y.ID+1)
	}
	x.Sources = append(slices.Clone(x.Sources), s)
	return s.ID
}

// change changes a source, if it is there. The old ones may be read by who was
// given the list.
func (x *List) change(source int, how func(*Source)) {
	if i := x.source(source); i >= 0 {
		x.Sources = slices.Clone(x.Sources)
		how(&x.Sources[i])
	}
}

// gather puts the servers of a subscription together anew, source after source and
// each server once. links are what one of the sources has just given; of the others
// there is what they gave before.
func (x *List) gather(source int, links []string) {
	was := make(map[string]Server, len(x.servers))
	for _, s := range x.servers {
		was[s.Key] = s
	}
	servers, at := make([]Server, 0, len(x.servers)), map[string]int{}
	add := func(s Server, from int) {
		if i, ok := at[s.Key]; ok {
			if !slices.Contains(servers[i].From, from) {
				servers[i].From = append(servers[i].From, from)
			}
			return
		}
		if len(servers) >= atMost {
			return
		}
		s.From = []int{from}
		at[s.Key], servers = len(servers), append(servers, s)
	}
	for _, src := range x.Sources {
		if src.ID == source {
			for _, raw := range links {
				s := Read(raw)
				s.Known = was[s.Key].Known
				add(s, src.ID)
			}
			continue
		}
		for _, s := range x.servers {
			if slices.Contains(s.From, src.ID) {
				add(s, src.ID)
			}
		}
	}
	x.servers = servers
}

// Problem is why a source did not load, the first one of those that did not, and
// which one it is.
func (l List) Problem() (Source, bool) {
	for _, s := range l.Sources {
		if !s.Off && s.Problem != "" {
			return s, true
		}
	}
	return Source{}, false
}

// Updated is when one of the sources was last loaded.
func (l List) Updated() (last time.Time) {
	for _, s := range l.Sources {
		if !s.Off && s.Updated.After(last) {
			last = s.Updated
		}
	}
	return last
}

// About is what the only source of a list says of itself: what is left of one of
// several is not what is left of them all.
func (l List) About() subscription.Meta {
	var on []Source
	for _, s := range l.Sources {
		if !s.Off {
			on = append(on, s)
		}
	}
	if len(on) != 1 {
		return subscription.Meta{}
	}
	return on[0].About
}

// Given says how many servers each source of a list has, the hidden ones among them.
func (l *Lists) Given(id string) map[int]int {
	l.mu.Lock()
	defer l.mu.Unlock()
	n := map[int]int{}
	if x := l.find(id); x != nil {
		for _, s := range x.servers {
			for _, from := range s.From {
				n[from]++
			}
		}
	}
	return n
}
