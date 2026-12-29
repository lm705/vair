package client

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"vair/mobile/internal/engine"
	"vair/mobile/internal/fetch"
	"vair/mobile/internal/lists"
	"vair/mobile/internal/testworld"
)

func (c *Client) tab(t *testing.T, list string) (v tabView) {
	t.Helper()
	if err := json.Unmarshal([]byte(c.Tab(list)), &v); err != nil {
		t.Fatal(err)
	}
	return v
}

func (c *Client) called(list string) string {
	var names []string
	for _, s := range c.lists.Servers(list) {
		names = append(names, s.Name)
	}
	return strings.Join(names, " ")
}

func ok(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

// A source is loaded as soon as it is added, and one that fails takes nothing of the
// others with it.
func TestAListOfTwoSources(t *testing.T) {
	one, two := newPanel(t, true), newPanel(t, true)
	two.says(200, trojan("192.0.2.2", "B")+"\n"+trojan("192.0.2.3", "C"))
	c, app := newClient(t)
	added, err := c.Add(one.URL + "/sub/secret-token")
	ok(t, err)
	id := added.Subscriptions[0]
	until(t, "loaded", func() bool { return c.called(id) == "A B" && !c.loading(id) })
	ok(t, c.AddSource(id, "\n"+two.URL+"/sub/secret-key\n"))
	until(t, "loaded from both", func() bool { return c.called(id) == "A B C" && !c.loading(id) })
	if one.asked.Load() != 1 {
		t.Error("the first one was asked again")
	}
	if err := c.AddSource(id, two.URL+"/sub/secret-key"); err != lists.ErrSourceThere {
		t.Error(err)
	}
	if err := c.AddSource(id, "https://a.example.com/a\npanel.example.com"); err != lists.ErrNoAddress || len(c.tab(t, id).Sources) != 2 {
		t.Errorf("one address of two is wrong: %v, %+v", err, c.tab(t, id).Sources)
	}

	two.says(502, "")
	one.says(200, trojan("192.0.2.4", "D"))
	c.Refresh(id)
	until(t, "loaded anew", func() bool { return c.called(id) == "D B C" && c.state(id).Sources[1].Problem != "" && !c.loading(id) })
	if v := c.tab(t, id); v.Sources[0].Problem != "" || v.Sources[1].Problem != "HTTP 502" || v.Sources[0].Servers != 1 || v.Sources[1].Servers != 2 ||
		v.Sources[1].Total != 10 || v.Usual != "Panel" || !v.Sources[1].On || v.Sources[1].Plain {
		t.Errorf("%+v", v)
	}
	if shown := c.Lists(); !strings.Contains(shown, `"whose":"Panel"`) || !strings.Contains(shown, `"sources":2`) || strings.Contains(shown, `"total"`) {
		t.Errorf("the window is given %s", shown)
	}
	if shown := c.Tab(id) + c.Lists() + c.Report() + strings.Join(app.Lines, "\n"); strings.Contains(shown, "secret") {
		t.Errorf("the secret is shown: %s", shown)
	}
	if got := c.Address(id, 2); got != two.URL+"/sub/secret-key" {
		t.Error(got)
	}

	// One that is off is not asked, and is loaded when it is on again.
	ok(t, c.SwitchSource(id, 2, false))
	if got := c.called(id); got != "D" {
		t.Error(got)
	}
	asked := two.asked.Load()
	c.Refresh(id)
	until(t, "loaded without the second", func() bool { return one.asked.Load() == 3 && !c.loading(id) })
	if two.asked.Load() != asked {
		t.Error("a source that is off was asked")
	}
	two.says(200, trojan("192.0.2.5", "E"))
	ok(t, c.SwitchSource(id, 2, true))
	until(t, "on again", func() bool { return c.called(id) == "D E" && !c.loading(id) })
	ok(t, c.RemoveSource(id, 1))
	if got := c.called(id); got != "E" {
		t.Error(got)
	}
	ok(t, c.AddSource(id, two.URL+"/sub/secret-key\n"+two.URL+"/sub/more")) // the first is there already
	until(t, "loaded from the new one", func() bool {
		v := c.tab(t, id)
		return len(v.Sources) == 2 && v.Sources[1].Servers == 1 && !c.loading(id)
	})
	if one.asked.Load() != 3 {
		t.Error("the first one was asked for the second")
	}
}

// A source added while the server is silent waits for it, and nobody is asked around
// the tunnel; then it alone is loaded.
func TestASourceWaitsForTheServer(t *testing.T) {
	one, two := newPanel(t, true), newPanel(t, false) // the second without encryption
	c, app := newClient(t)
	added, err := c.Add(one.URL + "/sub")
	ok(t, err)
	id := added.Subscriptions[0]
	until(t, "loaded", func() bool { return c.called(id) == "A B" && !c.loading(id) })

	two.says(200, trojan("192.0.2.3", "C"))
	ok(t, c.AddSource(id, two.URL+"/sub"))
	until(t, "refused", func() bool { return c.state(id).Sources[1].Problem == errPlainAddress.Error() && !c.loading(id) })
	if v := c.tab(t, id); !v.Sources[1].Plain {
		t.Error("the window is not told that it is without encryption")
	}
	protected := app.Protected.Load()
	c.connected(t, false)
	ok(t, c.SwitchSource(id, 2, true))
	until(t, "waits", func() bool { return c.state(id).Sources[1].Problem == errNotConnected.Error() && !c.loading(id) })
	c.Disconnect()
	c.connected(t, true)
	c.refreshDue()
	if got := c.called(id); got != "A B C" || one.asked.Load() != 1 || two.asked.Load() != 1 || app.Protected.Load() != protected {
		t.Errorf("%s, asked %d and %d times, %d around the tunnel", got, one.asked.Load(), two.asked.Load(), app.Protected.Load()-protected)
	}
}

// A server that Auto has picked is left when its source is removed.
func TestAServerIsLeftWithItsSource(t *testing.T) {
	one, two := newPanel(t, true), newPanel(t, true)
	one.says(200, serve(t))
	two.says(200, another(t, "two"))
	c, _ := newClient(t)
	added, err := c.Add(one.URL + "/sub")
	ok(t, err)
	id := added.Subscriptions[0]
	ok(t, c.AddSource(id, two.URL+"/sub"))
	until(t, "loaded", func() bool { return c.called(id) == "works two" && !c.loading(id) })
	_, _ = c.lists.Choose(id, "")
	use := func(i int) *session {
		used := c.session(&engine.Running{}, lists.Placed{Server: c.lists.Servers(id)[i], List: id})
		c.opened.Store(used)
		return used
	}
	defer c.opened.Store(nil)

	used := use(0)
	ok(t, c.RemoveSource(id, 1))
	until(t, "left", func() bool { return len(used.over) == 1 })
	if next := used.next.Load(); next == nil || next.Name != "two" {
		t.Fatalf("for %+v", next)
	}
	c.opened.Store(nil)

	// And not when it was another source's.
	ok(t, c.AddSource(id, one.URL+"/sub"))
	until(t, "loaded again", func() bool { return c.called(id) == "two works" && !c.loading(id) })
	used = use(0)
	ok(t, c.RemoveSource(id, 3))
	time.Sleep(100 * time.Millisecond)
	if len(used.over) != 0 {
		t.Error("left with another source's")
	}
}

// What the window is told of the exclusions: how many servers they hide, and what
// there is to leave out.
func TestWhatThereIsToExclude(t *testing.T) {
	c, _ := newClient(t)
	_, err := c.Add(trojan("192.0.2.1", "A") + "\n" + trojan("192.0.2.2", "B") + "\nvless://00000000-0000-4000-8000-000000000001@192.0.2.3:443?type=ws&security=tls#C")
	ok(t, err)
	ok(t, c.Exclude(lists.Own, lists.Exclusions{Rules: []string{"type:trojan", "security:reality", "name:x"}}))
	v := c.tab(t, lists.Own)
	if v.Hidden != 2 || len(v.Exclude.Rules) != 3 || len(v.Sources) != 0 {
		t.Errorf("%+v", v)
	}
	if got := v.Found.Type; len(got) != 2 || got[0] != (found{"trojan", 2}) || got[1] != (found{"vless", 1}) {
		t.Errorf("%+v", got)
	}
	if got := v.Found.Security; len(got) != 2 || got[0] != (found{"tls", 3}) || got[1] != (found{"reality", 0}) {
		t.Errorf("%+v", got)
	}
	if shown := c.Lists(); !strings.Contains(shown, `"hidden":2`) || !strings.Contains(shown, `"servers":1`) {
		t.Errorf("the window is given %s", shown)
	}
	ok(t, c.Exclude(lists.Own, lists.Exclusions{Off: true, Rules: v.Exclude.Rules}))
	if got := c.called(lists.Own); got != "A B C" || strings.Contains(c.Lists(), "hidden") {
		t.Errorf("with the rules off: %s", got)
	}
	if c.Tab("no such list") != "" {
		t.Error("a list that is not there")
	}
}

// By the clock, through the server alone, and no more once the user has disconnected.
func TestAListIsLoadedByTheClock(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c, app := newClient(t)
		var asked atomic.Int32
		site := func(ctx context.Context, network, address string) (net.Conn, error) {
			asked.Add(1)
			here, there := net.Pipe()
			go func() {
				defer there.Close()
				buf := make([]byte, 4096)
				_, _ = there.Read(buf)
				body := trojan("192.0.2.1", "A")
				_ = (&http.Response{StatusCode: 200, ProtoMajor: 1, ProtoMinor: 1, ContentLength: int64(len(body)), Body: io.NopCloser(strings.NewReader(body)), Close: true}).Write(there)
			}()
			return here, nil
		}
		connect := func() {
			c.connected(t, false)
			d := fetch.Dial(site)
			c.up.Store(&d)
			c.refreshDue()
			synctest.Wait()
		}
		is := func(when string, want int32) {
			t.Helper()
			synctest.Wait()
			if got := asked.Load(); got != want {
				t.Fatalf("%s: asked %d times, want %d", when, got, want)
			}
		}
		id, err := c.lists.Subscribe("http://panel.example.com/a")
		ok(t, err)
		connect()
		is("connected", 1)
		time.Sleep(23 * time.Hour)
		is("before a day is over", 1)
		time.Sleep(2 * time.Hour)
		is("a day later", 2)

		ok(t, c.SetRefresh(id, lists.Refresh{Minutes: 30}))
		is("another interval, already over", 3)
		time.Sleep(29 * time.Minute)
		is("29 minutes", 3)
		time.Sleep(62 * time.Minute)
		is("91 minutes", 6)

		ok(t, c.SetRefresh(id, lists.Refresh{Off: true, Minutes: 30}))
		time.Sleep(48 * time.Hour)
		is("switched off", 6)
		ok(t, c.SetRefresh(id, lists.Refresh{Minutes: 30}))
		is("switched on", 7)

		c.Disconnect()
		c.up.Store(nil)
		time.Sleep(48 * time.Hour)
		is("disconnected", 7)
		connect()
		is("connected again", 8)
		if app.Protected.Load() != 0 {
			t.Error("asked around the tunnel")
		}
	})
}

// The servers are tested after the list was loaded by itself, and not after the user
// had it loaded.
func TestTheServersAreTestedAfterwards(t *testing.T) {
	p := newPanel(t, true)
	p.says(200, testworld.Server{Addr: "127.0.0.1", Shadowsocks: testworld.FreePort(t)}.ShadowsocksLink("dead"))
	c, _ := newClient(t)
	id, err := c.lists.Subscribe(p.URL)
	ok(t, err)
	ok(t, c.SetRefresh(id, lists.Refresh{Test: lists.TestDelay}))
	c.Refresh(id)
	until(t, "loaded", func() bool { return c.called(id) == "dead" && !c.loading(id) })
	time.Sleep(50 * time.Millisecond)
	if s := c.lists.Servers(id)[0]; !s.Tested.IsZero() || strings.Contains(c.Lists(), `"testing":true`) {
		t.Errorf("tested: %+v", s)
	}
	c.connected(t, true)
	c.ask(id, 1) // as if its time had come
	c.refreshDue()
	until(t, "tested", func() bool { return !c.lists.Servers(id)[0].Tested.IsZero() })
}

// A server that Auto has picked is left when the user leaves it out of the list, and
// one chosen by hand is not.
func TestAnExcludedServerIsLeft(t *testing.T) {
	works := serve(t)
	c, _ := newClient(t)
	_, err := c.Add(works + "\n" + another(t, "two"))
	ok(t, err)
	_, _ = c.lists.Choose(lists.Own, "")
	first := lists.Placed{Server: c.lists.Servers(lists.Own)[0], List: lists.Own}
	used := c.session(&engine.Running{}, first)
	c.opened.Store(used)
	defer c.opened.Store(nil)
	left := func() bool { return len(used.over) == 1 }

	c.leaveHidden()
	if left() {
		t.Fatal("left without a reason")
	}
	ok(t, c.Exclude(lists.Own, lists.Exclusions{Rules: []string{"name:works", "name:two"}}))
	time.Sleep(100 * time.Millisecond)
	if left() {
		t.Error("left with no other one to go to")
	}
	ok(t, c.Exclude(lists.Own, lists.Exclusions{Rules: []string{"name:works"}}))
	until(t, "left", left)
	if next := used.next.Load(); next == nil || next.Name != "two" {
		t.Fatalf("for %+v", next)
	}
	// It is hidden too before the phone has gone over to it.
	c.opened.Store(nil)
	c.leaving.to = used.next.Load()
	ok(t, c.lists.SetExclusions(lists.Own, lists.Exclusions{Rules: []string{"name:two"}}))
	if s, err := c.pick(context.Background()); err != nil || s.Name != "works" {
		t.Errorf("picked %q: %v", s.Name, err)
	}

	used = c.session(&engine.Running{}, first)
	c.opened.Store(used)
	_, _ = c.lists.Choose(lists.Own, first.Key)
	ok(t, c.Exclude(lists.Own, lists.Exclusions{Rules: []string{"name:works"}}))
	time.Sleep(100 * time.Millisecond)
	if left() {
		t.Error("the user's own choice was left")
	}
}

// With the list Auto was chosen in, the choice goes to one it takes for one with it.
func TestAListIsRemoved(t *testing.T) {
	p := newPanel(t, true)
	p.says(200, serve(t))
	c, _ := newClient(t)
	added, err := c.Add(p.URL + "/sub")
	ok(t, err)
	id := added.Subscriptions[0]
	until(t, "loaded", func() bool { return c.called(id) == "works" && !c.loading(id) })
	_, err = c.Add(another(t, "two"))
	ok(t, err)
	c.auto(t, `{"lists":["own","`+id+`"]}`)
	_, _ = c.lists.Choose(id, "")
	used := c.session(&engine.Running{}, lists.Placed{Server: c.lists.Servers(id)[0], List: id})
	c.opened.Store(used)
	defer c.opened.Store(nil)
	c.ask(id, 1)

	ok(t, c.Remove(id))
	if got := c.lists.Chosen(); got != (lists.Choice{List: lists.Own}) {
		t.Errorf("chosen: %+v", got)
	}
	until(t, "left", func() bool { return len(used.over) == 1 })
	if next := used.next.Load(); next == nil || next.Name != "two" {
		t.Errorf("for %+v", next)
	}
	if len(c.asked) != 0 {
		t.Error("it is still to be loaded")
	}

	// One chosen by hand is gone with its list.
	_, _ = c.lists.Choose(lists.Own, c.key(t, lists.Own, "two"))
	ok(t, c.Remove(lists.Own))
	if got := c.lists.Chosen(); got != (lists.Choice{}) {
		t.Errorf("chosen: %+v", got)
	}
}
