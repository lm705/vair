package client

import (
	"cmp"
	"errors"
	"slices"
	"strings"
)

// The orders the servers of a list are shown in. The starred ones are ahead of the
// others in each. It is for the eyes alone: Auto picks by its own (lists.Ranked).
const (
	AsGiven   = "" // by the subscription, or by the user who added them
	ByDelay   = "delay"
	BySpeed   = "speed"
	ByName    = "name"
	ByCountry = "country"
)

var orders = []string{AsGiven, ByDelay, BySpeed, ByName, ByCountry}

// Order is the one there is.
func (c *Client) Order() string { return c.lists.Order() }

// Sort chooses another one, for all the lists.
func (c *Client) Sort(by string) error {
	if !slices.Contains(orders, by) {
		return errors.New("no such order")
	}
	err := c.lists.SetOrder(by)
	c.mu.Lock()
	for list, w := range c.busy {
		if w.testing != nil {
			w.places = standing(c.sorted(list))
			c.busy[list] = w
		}
	}
	c.mu.Unlock()
	c.tell()
	return err
}

// inOrder are the servers of a list as the window is to show them. While a test runs
// each stays where it was: a row must not go away from under the finger with every
// answer.
func (c *Client) inOrder(list string) []serverView {
	c.mu.Lock()
	held := c.busy[list].places
	c.mu.Unlock()
	servers := c.sorted(list)
	if held != nil {
		place := func(v serverView) int {
			if at, ok := held[v.Key]; ok {
				return at
			}
			return len(held) // it has come since
		}
		slices.SortStableFunc(servers, func(a, b serverView) int { return cmp.Compare(place(a), place(b)) })
	}
	return servers
}

// standing is where each server of a list is.
func standing(servers []serverView) map[string]int {
	at := make(map[string]int, len(servers))
	for i, v := range servers {
		at[v.Key] = i
	}
	return at
}

// sorted are the servers of a list in the order chosen.
func (c *Client) sorted(list string) []serverView {
	chosen := c.lists.Chosen()
	type row struct {
		serverView
		name    []rune
		country string
	}
	var rows []row
	for _, s := range c.lists.Servers(list) {
		v := show(s)
		v.Chosen = chosen.List == list && chosen.Key == s.Key
		rows = append(rows, row{v, []rune(strings.ToLower(v.Name)), country(v)})
	}
	by := c.lists.Order()
	slices.SortStableFunc(rows, func(a, b row) int {
		if a.Starred != b.Starred {
			return first(a.Starred)
		}
		switch by {
		case ByDelay:
			return byDelay(a.serverView, b.serverView)
		case BySpeed:
			if a.fast() != b.fast() {
				return first(a.fast())
			}
			if a.fast() && a.Speed != b.Speed {
				return cmp.Compare(b.Speed, a.Speed)
			}
			return byDelay(a.serverView, b.serverView)
		case ByName:
			return byName(a.name, b.name)
		case ByCountry:
			if (a.country == "") != (b.country == "") {
				return first(b.country == "")
			}
			return cmp.Or(cmp.Compare(a.country, b.country), byDelay(a.serverView, b.serverView))
		}
		return 0
	})
	out := make([]serverView, len(rows))
	for i, r := range rows {
		out[i] = r.serverView
	}
	return out
}

// first puts the one of two that something is true of before the other.
func first(it bool) int {
	if it {
		return -1
	}
	return 1
}

// fast says that it is known how fast a server is.
func (v serverView) fast() bool { return v.Ms > 0 && v.Speed > 0 && !v.Broken }

// byDelay has the ones that answered, the fastest first, then the ones not tested,
// the ones that did not answer, and the ones no engine takes.
func byDelay(a, b serverView) int {
	group := func(v serverView) int {
		switch {
		case v.Broken:
			return 3
		case v.Ms > 0:
			return 0
		case !v.Tested:
			return 1
		}
		return 2
	}
	if g := group(a); g != group(b) || g != 0 {
		return cmp.Compare(g, group(b))
	}
	return cmp.Compare(a.Ms, b.Ms)
}

// country is the code of the flag a server is shown with, or of the country it was
// seen to come out in.
func country(v serverView) string {
	if v.Flag != "" {
		code := []rune(v.Flag)
		return string([]rune{code[0] - '\U0001F1E6' + 'A', code[1] - '\U0001F1E6' + 'A'})
	}
	if v.Exit != nil {
		return strings.ToUpper(v.Exit.Code)
	}
	return ""
}

// byName compares names in small letters as people do: "server 2" is before
// "server 10".
func byName(a, b []rune) int {
	for len(a) > 0 && len(b) > 0 {
		x, afterX := number(a)
		y, afterY := number(b)
		if len(afterX) < len(a) && len(afterY) < len(b) {
			if c := cmp.Or(cmp.Compare(len(x), len(y)), cmp.Compare(x, y)); c != 0 {
				return c
			}
			a, b = afterX, afterY
			continue
		}
		if a[0] != b[0] {
			return cmp.Compare(a[0], b[0])
		}
		a, b = a[1:], b[1:]
	}
	return cmp.Compare(len(a), len(b))
}

// number takes the digits a text begins with, without the zeros ahead of them.
func number(s []rune) (digits string, rest []rune) {
	n := 0
	for n < len(s) && '0' <= s[n] && s[n] <= '9' {
		n++
	}
	return strings.TrimLeft(string(s[:n]), "0"), s[n:]
}
