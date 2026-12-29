package client

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"vair/mobile/internal/check"
	"vair/mobile/internal/lists"
)

// shownNames are the names of the user's own servers as the window has them.
func shownNames(t *testing.T, c *Client) string {
	t.Helper()
	var servers []serverView
	if err := json.Unmarshal([]byte(c.Servers(lists.Own)), &servers); err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, s := range servers {
		names = append(names, s.Name)
	}
	return strings.Join(names, ", ")
}

func TestTheOrderOfTheServers(t *testing.T) {
	c, _ := newClient(t)
	links := []string{
		trojan("192.0.2.1", "server 10"), trojan("192.0.2.2", "🇳🇱 Server 2"), trojan("192.0.2.3", "🇩🇪 b"), trojan("192.0.2.4", "🇳🇱 a"),
		trojan("192.0.2.5", "new"), trojan("192.0.2.6", "star"), "trojan://nothing",
	}
	if _, err := c.Add(strings.Join(links, "\n")); err != nil {
		t.Fatal(err)
	}
	for i, known := range []lists.Known{
		{Tested: time.Now(), Ms: 90, Speed: 5, Exit: &check.Exit{Code: "fi"}},
		{Tested: time.Now(), Ms: 80, Speed: 50},
		{Tested: time.Now()},
		{Tested: time.Now(), Ms: 70},
		{},
		{Starred: true},
	} {
		c.lists.Note(lists.Own, c.lists.Servers(lists.Own)[i].Key, func(k *lists.Known) { *k = known })
	}
	broken := c.lists.Servers(lists.Own)[6].Name
	for by, want := range map[string]string{
		AsGiven:   "star, server 10, Server 2, b, a, new, " + broken,
		ByDelay:   "star, a, Server 2, server 10, new, b, " + broken,
		BySpeed:   "star, Server 2, server 10, a, new, b, " + broken,
		ByCountry: "star, b, server 10, a, Server 2, new, " + broken,
	} {
		if err := c.Sort(by); err != nil {
			t.Fatal(err)
		}
		if got := shownNames(t, c); got != want || c.Order() != by {
			t.Errorf("%q: %s", by, got)
		}
	}
	if c.Sort("size") == nil || c.Order() == "size" {
		t.Error("an order there is not")
	}

	// While a test runs a server stays where it is, and goes to its place at the end.
	_ = c.Sort(ByDelay)
	before := shownNames(t, c)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	c.busy[lists.Own] = work{testing: cancel, places: standing(c.sorted(lists.Own))}
	c.lists.Measured(lists.Own, c.lists.Servers(lists.Own)[4].Key, 10, "", time.Now())
	if got := shownNames(t, c); got != before {
		t.Errorf("during a test: %s", got)
	}
	_, _ = c.Add(trojan("192.0.2.9", "late"))
	if got := shownNames(t, c); got != before+", late" {
		t.Errorf("with one more: %s", got)
	}
	_ = c.Sort(ByDelay) // the user asks for it again
	if got := shownNames(t, c); !strings.HasPrefix(got, "star, new, a, ") {
		t.Errorf("sorted during a test: %s", got)
	}
	if ctx.Err() != nil {
		t.Error("the test was stopped")
	}
}

func TestNamesAreComparedAsPeopleDo(t *testing.T) {
	order := []string{"", "1", "02", "10", "a", "a 2 x", "a 10", "a 10 b", "b", "сервер 9", "сервер 10"}
	for i, a := range order {
		for j, b := range order {
			got := byName([]rune(a), []rune(b))
			if want := i - j; got < 0 != (want < 0) || got > 0 != (want > 0) {
				t.Errorf("%q and %q: %d", a, b, got)
			}
		}
	}
}
