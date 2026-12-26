package client

import (
	"encoding/json"
	"strings"
	"testing"

	"vair/internal/link"
	"vair/mobile/internal/engine"
	"vair/mobile/internal/keeper"
	"vair/mobile/internal/lists"
	"vair/mobile/internal/testworld"
)

// edit changes a server as the window does it.
func (c *Client) edit(t *testing.T, list, key string, change func(*link.ConfigForm)) (string, error) {
	t.Helper()
	text, err := c.Form(list, key)
	if err != nil {
		return "", err
	}
	var f link.ConfigForm
	if err := json.Unmarshal([]byte(text), &f); err != nil {
		t.Fatal(err)
	}
	change(&f)
	filled, _ := json.Marshal(f)
	return c.Edit(list, key, string(filled))
}

// The connection to a server goes on under another name of it, and is made anew
// when the server is another one.
func TestAServerInUseIsEdited(t *testing.T) {
	c, app := newClient(t)
	if _, err := c.Add(trojan("192.0.2.1", "one") + "\n" + trojan("192.0.2.2", "two")); err != nil {
		t.Fatal(err)
	}
	s := c.lists.Servers(lists.Own)[0]
	use := func(list string) (stopped func() bool) {
		c.Disconnect()
		c.connected(t, true)
		c.server.Store(&s)
		c.opened.Store(c.session(&engine.Running{}, lists.Placed{Server: s, List: list}))
		c.report(keeper.Connected, 77, "")
		c.mu.Lock()
		done := c.done
		c.mu.Unlock()
		return func() bool {
			select {
			case <-done:
				return true
			default:
				return false
			}
		}
	}
	another := func(f *link.ConfigForm) { f.Name = "another" }
	moved := func(f *link.ConfigForm) { f.Address = "192.0.2.9" }

	if err := c.Choose(lists.Own, s.Key); err != nil {
		t.Fatal(err)
	}
	stopped := use(lists.Own)
	if list, err := c.edit(t, lists.Own, s.Key, another); err != nil || list != lists.Own || stopped() {
		t.Errorf("another name: %q %v, stopped: %v", list, err, stopped())
	}
	if s := c.inUse(); s.Name != "another" || s.Ms != 77 {
		t.Errorf("shown: %+v", s)
	}
	if last := lastState(app); !strings.HasPrefix(last, keeper.Connected+" [another]") {
		t.Errorf("told %q", last)
	}
	if _, err := c.edit(t, lists.Own, c.key(t, lists.Own, "two"), func(f *link.ConfigForm) { f.Port = 8443 }); err != nil || stopped() {
		t.Errorf("a server not in use: %v, stopped: %v", err, stopped())
	}
	if _, err := c.edit(t, lists.Own, s.Key, moved); err != nil || !stopped() || c.lists.Chosen().Key != c.key(t, lists.Own, "another") {
		t.Errorf("another address: %v, stopped: %v", err, stopped())
	}

	// The fastest one of the list, whichever it is.
	s = c.lists.Servers(lists.Own)[0]
	c.Disconnect()
	if err := c.Choose(lists.Own, ""); err != nil {
		t.Fatal(err)
	}
	stopped = use(lists.Own)
	if _, err := c.edit(t, lists.Own, s.Key, func(f *link.ConfigForm) { f.Name = "third" }); err != nil || stopped() || c.inUse().Name != "third" {
		t.Errorf("the fastest, another name: %v, stopped: %v", err, stopped())
	}
	if _, err := c.edit(t, lists.Own, s.Key, func(f *link.ConfigForm) { f.Address = "192.0.2.10" }); err != nil || !stopped() {
		t.Errorf("the fastest, another address: %v, stopped: %v", err, stopped())
	}
	c.Disconnect()

	for what, change := range map[string]func(*link.ConfigForm){
		"address is required":  func(f *link.ConfigForm) { f.Address = "" },
		lists.ErrThere.Error(): func(f *link.ConfigForm) { f.Address, f.Port = "192.0.2.10", 443 },
	} {
		if _, err := c.edit(t, lists.Own, c.key(t, lists.Own, "two"), change); err == nil || err.Error() != what {
			t.Errorf("%v, not %s", err, what)
		}
	}
	if _, err := c.edit(t, lists.Own, "gone", another); err != errGone {
		t.Errorf("one that is gone: %v", err)
	}
	if _, err := c.Add("trojan://nothing"); err != nil {
		t.Fatal(err)
	}
	if all := c.lists.Servers(lists.Own); len(all) != 3 {
		t.Errorf("%+v", all)
	} else if _, err := c.Form(lists.Own, all[2].Key); err != errNotEditable {
		t.Errorf("a broken one: %v", err)
	}
	if _, err := c.Edit(lists.Own, "gone", "{"); err == nil {
		t.Error("no form")
	}
}

func lastState(app *testworld.Phone) string {
	app.Mu.Lock()
	defer app.Mu.Unlock()
	if len(app.States) == 0 {
		return ""
	}
	return app.States[len(app.States)-1]
}
