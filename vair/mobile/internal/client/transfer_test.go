package client

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"vair/internal/subscription"
	"vair/mobile/internal/lists"
	"vair/mobile/internal/settings"
	"vair/mobile/internal/transfer"
)

func packed(t *testing.T, c *Client, file []byte) (v packedView) {
	t.Helper()
	got, err := c.Unpack(file, "a long password")
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal([]byte(got), &v); err != nil {
		t.Fatal(err)
	}
	return v
}

// Another phone has all of it after the file: the servers, the subscriptions with
// theirs, what is chosen and how all is set. What was here stays.
func TestAFileForAnotherPhone(t *testing.T) {
	old, _ := newClient(t)
	const address = "https://panel.example.com/key"
	id, err := old.lists.Subscribe(address)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := old.lists.Loaded(id, 1, []string{trojan("192.0.2.1", "A"), trojan("192.0.2.2", "B")}, &subscription.Meta{Title: "Panel"}, time.Now()); err != nil {
		t.Fatal(err)
	}
	if _, err := old.Add(trojan("192.0.2.3", "own") + "\n" + trojan("192.0.2.4", "both")); err != nil {
		t.Fatal(err)
	}
	b := old.lists.Servers(id)[1].Key
	_ = old.Rename(id, "Mine")
	_ = old.Star(id, b, true)
	_ = old.Choose(id, b)
	_ = old.Sort(ByName)
	if err := old.Set(`{"mode":"only_selected","proxy":["example.com"],"onlyChosen":true,"chosen":["com.example"],"auto":{"lists":["own","` + id + `"]},"share":{"on":true,"port":3000}}`); err != nil {
		t.Fatal(err)
	}
	file, err := old.Pack("a long password")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(file), "192.0.2") || strings.Contains(string(file), "example") {
		t.Fatal("the file can be read without the password")
	}

	c, _ := newClient(t)
	v := packed(t, c, file)
	if v.Servers != 2 || v.NewServers != 2 || v.Subscriptions != 1 || v.NewSubscriptions != 1 || v.Made == 0 || v.Settings.Mode != settings.Selected || len(v.Settings.Inside()) != 1 {
		t.Errorf("%+v", v)
	}
	if all, _ := c.lists.All(); len(all) != 1 || c.Ready() || c.set.Load().OnlyChosen {
		t.Error("a look at a file changed something")
	}
	if err := c.Take(file, "another password", true, true); err != transfer.ErrPassword {
		t.Errorf("another password: %v", err)
	}
	if err := c.Take(file, "a long password", true, true); err != nil {
		t.Fatal(err)
	}
	all, counts := c.lists.All()
	if len(all) != 2 || counts[0] != 2 || counts[1] != 2 || all[1].Title() != "Mine" || all[1].Sources[0].Address != address || all[1].ID == id {
		t.Fatalf("%+v %v", all, counts)
	}
	servers := c.lists.Servers(all[1].ID)
	if got := c.lists.Chosen(); got.List != all[1].ID || got.Key != b || !servers[1].Starred || servers[0].Starred {
		t.Errorf("chosen %+v of %+v", got, servers)
	}
	s := c.set.Load()
	if s.Mode != settings.Selected || s.Share.On || s.Share.Port != 3000 || len(s.Share.Pass) != 12 || !s.OnlyChosen || c.Order() != ByName {
		t.Errorf("%+v", s)
	}
	if len(s.Auto.Lists) != 2 || s.Auto.Lists[0] != lists.Own || s.Auto.Lists[1] != all[1].ID {
		t.Errorf("Auto picks from %v", s.Auto.Lists)
	}

	// A second time there is nothing new, and nothing comes twice.
	if v := packed(t, c, file); v.NewServers != 0 || v.NewSubscriptions != 0 || v.Servers != 2 {
		t.Errorf("again: %+v", v)
	}
	_ = c.Take(file, "a long password", true, false)
	if all, counts := c.lists.All(); len(all) != 2 || counts[0] != 2 || counts[1] != 2 {
		t.Errorf("%+v %v", all, counts)
	}
}

func TestAFileTakesNothingAway(t *testing.T) {
	old, _ := newClient(t)
	const address = "https://panel.example.com/key"
	id, _ := old.lists.Subscribe(address)
	_, _ = old.lists.Loaded(id, 1, []string{trojan("192.0.2.1", "old")}, nil, time.Now())
	_, _ = old.Add(trojan("192.0.2.3", "theirs"))
	file, err := old.Pack("a long password")
	if err != nil {
		t.Fatal(err)
	}

	c, _ := newClient(t)
	_, _ = c.Add(trojan("192.0.2.9", "mine"))
	mine := c.lists.Chosen()
	here, _ := c.lists.Subscribe(address)
	_, _ = c.lists.Loaded(here, 1, []string{trojan("192.0.2.1", "old"), trojan("192.0.2.2", "newer")}, nil, time.Now())
	if err := c.Set(`{"mode":"bypass_countries"}`); err != nil {
		t.Fatal(err)
	}
	if err := c.Take(file, "a long password", true, false); err != nil {
		t.Fatal(err)
	}
	if got := shownNames(t, c); got != "mine, theirs" {
		t.Error(got)
	}
	if n := len(c.lists.Servers(here)); n != 2 {
		t.Errorf("the subscription has %d servers", n)
	}
	if c.lists.Chosen() != mine || c.set.Load().Mode != settings.Countries {
		t.Errorf("chosen %+v, %+v", c.lists.Chosen(), c.set.Load())
	}
}

// A file of a newer Vair may have an order this one does not know.
func TestAnUnknownOrderIsPassedOver(t *testing.T) {
	old, _ := newClient(t)
	ok(t, old.lists.SetOrder("by the moon"))
	ok(t, old.Set(`{"mode":"only_selected"}`))
	file, err := old.Pack("a long password")
	ok(t, err)
	c, _ := newClient(t)
	ok(t, c.Sort(ByName))
	ok(t, c.Take(file, "a long password", true, true))
	if c.Order() != ByName || c.set.Load().Mode != settings.Selected {
		t.Error(c.Order(), c.set.Load().Mode)
	}
}
