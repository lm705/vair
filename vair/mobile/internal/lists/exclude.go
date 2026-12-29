package lists

import (
	"iter"
	"slices"
	"strings"

	"vair/internal/exclude"
)

// Exclusions hide servers of a list. They stay in it, and are back at once when
// the rules are other ones.
type Exclusions struct {
	Off   bool     `json:"off,omitempty"`
	Rules []string `json:"rules,omitempty"` // as internal/exclude has them
}

// SetExclusions keeps other ones. A rule of nothing hides nothing, and is left out.
func (l *Lists) SetExclusions(id string, now Exclusions) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	x := l.find(id)
	if x == nil {
		return nil
	}
	x.Exclude = Exclusions{Off: now.Off}
	seen := map[string]bool{}
	for _, r := range now.Rules {
		column, value := exclude.Split(r)
		value = strings.TrimSpace(value)
		r = column + ":" + value
		if same := strings.ToLower(r); value != "" && !seen[same] {
			seen[same] = true
			x.Exclude.Rules = append(x.Exclude.Rules, r)
		}
	}
	return l.save()
}

// Unfiltered are the servers of the sources that are on, the excluded ones among
// them, and how many of them the exclusions hide.
func (l *Lists) Unfiltered(id string) (servers []Server, hidden int) {
	l.mu.Lock()
	defer l.mu.Unlock()
	x := l.find(id)
	if x == nil {
		return nil, 0
	}
	on, excluded := x.on(), x.excluded()
	for _, s := range x.servers {
		if !on(s) {
			continue
		}
		servers = append(servers, s)
		if excluded(s) {
			hidden++
		}
	}
	return servers, hidden
}

// Hides says whether a server is in a list and hidden there.
func (l *Lists) Hides(id, key string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	x := l.find(id)
	if x == nil {
		return false
	}
	i := slices.IndexFunc(x.servers, func(s Server) bool { return s.Key == key })
	return i >= 0 && !x.shows()(x.servers[i])
}

// excluded says which servers the exclusions hide.
func (x *List) excluded() func(Server) bool {
	rules := x.Exclude.Rules
	if x.Exclude.Off {
		rules = nil
	}
	return func(s Server) bool { return exclude.Hides(s.Name, s.Protocol, s.Host, s.Network, s.Security, rules) }
}

// on says which servers a source has that is not off.
func (x *List) on() func(Server) bool {
	if !slices.ContainsFunc(x.Sources, func(s Source) bool { return s.Off }) {
		return func(Server) bool { return true }
	}
	off := map[int]bool{}
	for _, s := range x.Sources {
		off[s.ID] = s.Off
	}
	return func(s Server) bool { return slices.ContainsFunc(s.From, func(id int) bool { return !off[id] }) }
}

// shows says which servers are not hidden, and shown gives them.
func (x *List) shows() func(Server) bool {
	on, excluded := x.on(), x.excluded()
	return func(s Server) bool { return on(s) && !excluded(s) }
}

func (x *List) shown() iter.Seq[Server] {
	shows := x.shows()
	return func(yield func(Server) bool) {
		for _, s := range x.servers {
			if shows(s) && !yield(s) {
				return
			}
		}
	}
}
