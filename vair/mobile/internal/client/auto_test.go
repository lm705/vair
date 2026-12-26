package client

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"vair/mobile/internal/check"
	"vair/mobile/internal/engine"
	"vair/mobile/internal/lists"
	"vair/mobile/internal/testworld"
)

// another is one more server for the page of serve.
func another(t *testing.T, name string) string {
	s := testworld.Server{Addr: "127.0.0.1", Shadowsocks: testworld.FreePort(t), Name: "page.example.com", IP: "127.0.0.1"}
	s.Run(t)
	return s.ShadowsocksLink(name)
}

func (c *Client) auto(t *testing.T, settings string) {
	t.Helper()
	if err := c.Set(`{"auto":` + settings + `}`); err != nil {
		t.Fatal(err)
	}
}

func (c *Client) key(t *testing.T, list, name string) string {
	t.Helper()
	for _, s := range c.lists.Servers(list) {
		if s.Name == name {
			return s.Key
		}
	}
	t.Fatalf("no %s", name)
	return ""
}

// Auto picks by the speed a check has found, out of the lists it has, and goes
// over to a faster server when the one in use is slow.
func TestHowAutoPicks(t *testing.T) {
	one, two := serve(t), another(t, "two")
	c, _ := newClient(t)
	if _, err := c.Add(one); err != nil {
		t.Fatal(err)
	}
	sub, _ := c.lists.Subscribe("https://panel.example.com/a")
	_, _ = c.lists.Loaded(sub, 1, []string{two}, nil, time.Now())
	_, _ = c.lists.Choose(lists.Own, "")
	picks := func(want string) lists.Placed {
		t.Helper()
		s, err := c.pick(context.Background())
		if err != nil || s.Name != want {
			t.Errorf("%q and not %q: %v", s.Name, want, err)
		}
		return s
	}
	picks("works")
	c.lists.Note(sub, c.key(t, sub, "two"), func(k *lists.Known) { k.Speed = 90 })
	c.auto(t, `{"bySpeed":true}`)
	picks("works") // its list alone
	c.auto(t, fmt.Sprintf(`{"bySpeed":true,"lists":["own","%s","removed since"]}`, sub))
	used := picks("two")
	if used.List != sub {
		t.Errorf("in the list %s", used.List)
	}
	var shown []listView
	_ = json.Unmarshal([]byte(c.Lists()), &shown)
	for _, l := range shown {
		if !l.Fastest || l.Pool != 2 || l.Pools != 2 {
			t.Errorf("%+v", l)
		}
	}

	c.opened.Store(c.session(&engine.Running{}, used))
	defer c.opened.Store(nil)
	leaves := func(ms int64, want bool) {
		t.Helper()
		if c.leave(context.Background(), ms) != want {
			t.Errorf("%d ms: left %v", ms, !want)
		}
	}
	leaves(900, false)
	leaves(900, false) // it is not minded
	c.auto(t, fmt.Sprintf(`{"slow":300,"bySpeed":true,"lists":["own","%s"]}`, sub))
	leaves(900, false)
	leaves(200, false)
	leaves(900, false)
	leaves(900, true)
	picks("works")
	leaves(900, false)
	leaves(900, false) // looked just now
	c.leaving = leaving{}
	leaves(301, false)
	if _, err := c.lists.Choose(sub, used.Key); err != nil {
		t.Fatal(err)
	}
	leaves(900, false) // the user's own choice
}

// The user has Auto leave its server: for the best of the others, for each of them
// before one it has been on, and for none that does not answer.
func TestTheUserSwitchesTheServer(t *testing.T) {
	one := serve(t)
	c, _ := newClient(t)
	dead := testworld.Server{Addr: "127.0.0.1", Shadowsocks: testworld.FreePort(t)}.ShadowsocksLink("dead")
	if _, err := c.Add(one); err != nil {
		t.Fatal(err)
	}
	if err := c.SwitchServer(); err != errNoConnection {
		t.Errorf("without a connection: %v", err)
	}
	_, _ = c.lists.Choose(lists.Own, "")
	on := func(want string) { // connects to what is picked, as the keeper does
		t.Helper()
		if old := c.opened.Load(); old != nil {
			c.leaving.to = old.next.Load()
		}
		s, err := c.pick(context.Background())
		if err != nil || s.Name != want {
			t.Fatalf("on %q and not on %q: %v", s.Name, want, err)
		}
		c.opened.Store(c.session(&engine.Running{}, s))
	}
	defer c.opened.Store(nil)
	switches := func(want error) {
		t.Helper()
		if err := c.SwitchServer(); err != want {
			t.Fatalf("%v and not %v", err, want)
		}
		if told := len(c.opened.Load().over) == 1; told != (want == nil) {
			t.Errorf("the connection is told to end: %v", told)
		}
	}
	on("works")
	switches(errNoOther)
	if _, err := c.Add(dead); err != nil {
		t.Fatal(err)
	}
	switches(errNoOtherAnswers)
	if _, err := c.Add(another(t, "two") + "\n" + another(t, "three")); err != nil {
		t.Fatal(err)
	}
	c.auto(t, `{"bySpeed":true}`) // for an order that is known
	c.lists.Note(lists.Own, c.key(t, lists.Own, "works"), func(k *lists.Known) { k.Speed = 90 })
	c.lists.Note(lists.Own, c.key(t, lists.Own, "two"), func(k *lists.Known) { k.Speed = 80 })
	c.lists.Note(lists.Own, c.key(t, lists.Own, "three"), func(k *lists.Known) { k.Speed = 70 })
	for _, next := range []string{"two", "three", "works", "two"} {
		switches(nil)
		on(next)
	}
	if _, err := c.lists.Choose(lists.Own, c.key(t, lists.Own, "two")); err != nil {
		t.Fatal(err)
	}
	if err := c.SwitchServer(); err != nil || len(c.opened.Load().over) != 0 {
		t.Errorf("a server chosen by hand was left: %v", err)
	}
}

// A check finds out what is wanted, of the servers that answer.
func TestACheckOfEverything(t *testing.T) {
	works := serve(t)
	c, _ := newClient(t)
	dead := testworld.Server{Addr: "127.0.0.1", Shadowsocks: testworld.FreePort(t)}.ShadowsocksLink("dead")
	if _, err := c.Add(works + "\n" + dead); err != nil {
		t.Fatal(err)
	}
	site := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/exit" {
			_, _ = io.WriteString(w, `{"ip":"203.0.113.7","country":"Germany","country_code":"DE"}`)
			return
		}
		_, _ = io.WriteString(w, strings.Repeat("a", check.SpeedBytes))
	}))
	defer site.Close()
	at := strings.Replace(site.URL, "127.0.0.1", "page.example.com", 1) // a name only the server knows
	defer func(exit, speed string) { check.ExitURL, check.SpeedURL = exit, speed }(check.ExitURL, check.SpeedURL)
	check.ExitURL, check.SpeedURL = at+"/exit", at+"/file"
	quiet := func() bool { return !strings.Contains(c.Lists(), `"testing":true`) }
	c.Check(lists.Own, c.key(t, lists.Own, "works"), Wanted{})
	until(t, "one is checked", quiet)
	if s := c.lists.Servers(lists.Own); s[0].Ms == 0 || s[0].Speed != 0 || s[0].Exit != nil || !s[1].Tested.IsZero() {
		t.Errorf("%+v", s)
	}
	c.Check(lists.Own, "", Wanted{Speed: true, Exit: true, Services: true})
	until(t, "all are checked", quiet)
	s := c.lists.Servers(lists.Own)
	if s[0].Speed <= 0 || s[0].Exit == nil || s[0].Exit.Code != "DE" || len(s[0].Services) != len(check.Services()) || len(s[0].Past) != 2 {
		t.Errorf("%+v", s[0])
	}
	if s[1].Tested.IsZero() || s[1].Exit != nil || c.lists.Dead(lists.Own) != 1 {
		t.Errorf("%+v", s[1])
	}
}
