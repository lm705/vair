package client

import (
	"context"
	"strings"
	"testing"

	"vair/mobile/internal/crash"
	"vair/mobile/internal/lists"
)

// A server that Vair has crashed with is left alone: by Auto, by a test of its list
// and by a connection. The user's own test of it is made, and lets it in again.
func TestAServerThatStopsVairIsLeftAlone(t *testing.T) {
	c, _ := newClient(t)
	_, err := c.Add(serve(t) + "\n" + another(t, "two"))
	ok(t, err)
	bad := c.key(t, lists.Own, "works")
	for range 2 {
		c.blame.Begin(bad)
		c.blame.Close()
		c.blame, err = crash.NewBlame(c.dir, "0", true)
		ok(t, err)
	}
	problem := func() string {
		for _, s := range c.lists.Servers(lists.Own) {
			if s.Key == bad {
				return s.Problem
			}
		}
		return ""
	}

	_, _ = c.lists.Choose(lists.Own, "")
	if s, err := c.pick(context.Background()); err != nil || s.Name != "two" {
		t.Errorf("Auto picks %q: %v", s.Name, err)
	}
	<-c.begin(context.Background(), lists.Own, "", Wanted{})
	if got := problem(); got != errStopsVair.Error() {
		t.Errorf("a test of the list says %q", got)
	}
	_, _ = c.lists.Choose(lists.Own, bad)
	if _, err := c.open(context.Background()); err != errStopsVair {
		t.Errorf("a connection: %v", err)
	}
	if !strings.Contains(c.Report(), "left alone: 1 servers") {
		t.Error("the report does not say so")
	}

	<-c.begin(context.Background(), lists.Own, bad, Wanted{})
	if got := problem(); got != "" || c.blame.Out(bad) || c.blame.Count() != 0 {
		t.Errorf("after the user's test: %q", got)
	}
}
