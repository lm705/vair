package client

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"vair/mobile/internal/check"
	"vair/mobile/internal/engine"
	"vair/mobile/internal/keeper"
	"vair/mobile/internal/lists"
	"vair/mobile/internal/rules"
	"vair/mobile/internal/settings"
)

func (c *Client) shown(t *testing.T) (v connectionView) {
	t.Helper()
	if err := json.Unmarshal([]byte(c.Connection()), &v); err != nil {
		t.Fatal(err)
	}
	return v
}

// The settings are the next connection's, and the window is told when they are
// not those of the one there is.
func TestSettingsAreForTheNextConnection(t *testing.T) {
	c, _ := newClient(t)
	if s := c.Settings(); !strings.Contains(s, `"mode":"proxy_all"`) || !strings.Contains(s, `"ipv6":"blocked"`) {
		t.Errorf("nothing set: %s", s)
	}
	if err := c.Set(`{"mode":`); err == nil {
		t.Error("half of the settings were taken")
	}
	c.wishNow()
	if v := c.shown(t); v.Outdated || v.Past.Mode != "proxy_all" || !v.Past.LAN {
		t.Errorf("%+v", v)
	}
	for _, step := range []struct {
		set      string
		outdated bool
	}{
		{`{"countries":["ru"],"block":[]}`, false}, // nothing to this mode
		{`{"mode":"bypass_countries","countries":["kz"],"direct":["a.example","b.example"],"apps":["com.example"],"ipv6":"direct","closeLan":true}`, true},
		{`{"onlyChosen":true,"chosen":["com.example"]}`, true},
		{`{"onlyChosen":true,"apps":["com.example"]}`, false}, // while none is chosen all go through
		{`{"chosen":["com.example"]}`, false},
		{`{}`, false},
	} {
		if err := c.Set(step.set); err != nil {
			t.Fatal(err)
		}
		if v := c.shown(t); v.Outdated != step.outdated || v.Past.Mode != "proxy_all" {
			t.Errorf("%s: %+v", step.set, v)
		}
	}
	if err := c.Set(`{"mode":"bypass_countries","countries":["kz"],"direct":["a.example","b.example"],"apps":["com.example"],"ipv6":"direct","closeLan":true}`); err != nil {
		t.Fatal(err)
	}
	c.wishNow()
	want := pastView{Mode: "bypass_countries", Countries: []string{"kz"}, Sites: 2, Apps: 1, IPv6: true}
	if v := c.shown(t); v.Outdated || text(v.Past) != text(want) {
		t.Errorf("%+v", v)
	}
	if err := c.Set(`{"onlyChosen":true,"chosen":["com.example","org.example"],"apps":["com.example"]}`); err != nil {
		t.Fatal(err)
	}
	c.wishNow()
	if v := c.shown(t); v.Past.Only != 2 || v.Past.Apps != 0 {
		t.Errorf("only some apps: %+v", v.Past)
	}
	if got := c.Report(); !strings.Contains(got, "apps through the VPN: 2, the others past it") || strings.Contains(got, "example") {
		t.Errorf("the report of it:\n%s", got)
	}
}

// The traffic is counted over all the engines there have been, and the server's
// address is asked for through it.
func TestWhatTheWindowIsToldOfTheConnection(t *testing.T) {
	p := newPanel(t, true)
	p.says(200, `{"ip":"203.0.113.7","country":"Germany","country_code":"DE","city":"Frankfurt"}`)
	was := check.ExitURL
	check.ExitURL = p.URL
	defer func() { check.ExitURL = was }()
	c, app := newClient(t)
	if err := c.AskExit(); err != errNoConnection {
		t.Errorf("without a connection: %v", err)
	}
	through := c.connected(t, true)
	protected := app.Protected.Load()
	if err := c.AskExit(); err != nil {
		t.Fatal(err)
	}
	v := c.shown(t)
	if v.Exit == nil || v.Exit.IP != "203.0.113.7" || v.Exit.Code != "DE" || through.Load() == 0 || app.Protected.Load() != protected {
		t.Errorf("%+v, %d through the server", v, through.Load())
	}
	p.says(200, "<html>sign in</html>")
	if err := c.AskExit(); err == nil || err.Error() != "the answer had no address in it" {
		t.Errorf("a page: %v", err)
	}

	for range 2 {
		pulse := keeper.NewPulse()
		pulse.Sent(100)
		pulse.Received(1000)
		c.mu.Lock()
		c.tally.add(pulse)
		c.tally.since = time.Unix(5, 0)
		c.mu.Unlock()
	}
	s := lists.Read(trojan("192.0.2.1", "🇩🇪%20Frankfurt%201"))
	c.server.Store(&s)
	if v := c.shown(t); v.Down != 2000 || v.Up != 200 || v.Since != 5 || v.Server.Flag != "🇩🇪" || v.Server.Name != "Frankfurt 1" || v.Server.Security != "tls" {
		t.Errorf("%+v %+v", v, v.Server)
	}
	c.Disconnect()
	if v := c.shown(t); v.Down != 0 || v.Exit != nil || v.Server != nil || v.Since != 0 {
		t.Errorf("disconnected: %+v", v)
	}
}

// A server has one number in the window: the last one measured, by a test or by
// the connection.
func TestTheServerInUseHasTheNumberOfItsList(t *testing.T) {
	c, _ := newClient(t)
	if _, err := c.Add(trojan("192.0.2.1", "one")); err != nil {
		t.Fatal(err)
	}
	s := c.lists.Servers(lists.Own)[0]
	c.server.Store(&s)
	c.opened.Store(c.session(&engine.Running{}, lists.Placed{Server: s, List: lists.Own}))
	defer c.opened.Store(nil)
	ms := func() [2]int64 { return [2]int64{c.inUse().Ms, c.lists.Servers(lists.Own)[0].Ms} }
	c.report(keeper.Connected, 77, "")
	if got := ms(); got != [2]int64{77, 77} {
		t.Errorf("connected: %v", got)
	}
	c.report(keeper.Connected, 0, "") // the apps were answered, and nothing was measured
	c.lists.Measured(lists.Own, s.Key, 55, "", time.Now())
	if got := ms(); got != [2]int64{55, 55} {
		t.Errorf("tested: %v", got)
	}
}

func TestTheFlagOfAName(t *testing.T) {
	for in, want := range map[string][2]string{
		"🇩🇪 Germany":          {"🇩🇪", "Germany"},
		"Fast 🇳🇱 2":           {"🇳🇱", "Fast 2"},
		"[🇫🇷] Paris 🇩🇪":       {"🇫🇷", "[ ] Paris 🇩🇪"},
		"🇫🇮":                  {"🇫🇮", "FI"},
		"no flag":             {"", "no flag"},
		"🚀 a half \U0001F1E9": {"", "🚀 a half \U0001F1E9"},
	} {
		if f, rest := flag(in); f != want[0] || rest != want[1] {
			t.Errorf("%q: %q %q", in, f, rest)
		}
	}
}

// The lists of a routing mode are asked for when they are old, through the server
// alone, and a page in place of one changes nothing.
func TestTheListsAreLoadedThroughTheServer(t *testing.T) {
	p := newPanel(t, true)
	p.says(200, "example.com\nexample.org\n")
	list := rules.List{File: "gfw.txt", URL: p.URL}
	defer func() { listsOf = rules.Of }()
	listsOf = func(settings.Settings) []rules.List { return []rules.List{list} }
	c, app := newClient(t)
	if err := c.Set(`{"mode":"only_blocked_cn"}`); err != nil {
		t.Fatal(err)
	}
	// begin is a connection for which the list is so old.
	var path string
	begin := func(up bool, age time.Duration) (through *atomic.Int32) {
		t.Helper()
		w := c.wishNow()
		path = filepath.Join(w.Lists, list.File)
		if err := os.WriteFile(path, []byte("old"), 0o600); err != nil {
			t.Fatal(err)
		}
		at := time.Now().Add(-age)
		if err := os.Chtimes(path, at, at); err != nil {
			t.Fatal(err)
		}
		return c.connected(t, up)
	}
	has := func(when, want string) {
		t.Helper()
		if data, _ := os.ReadFile(path); string(data) != want {
			t.Errorf("%s: %q", when, data)
		}
		c.Disconnect()
	}
	if err := os.MkdirAll(filepath.Join(c.dir, "rules"), 0o700); err != nil {
		t.Fatal(err)
	}

	begin(false, 48*time.Hour)
	c.refreshRules()
	has("the server does not answer", "old")
	begin(true, time.Hour)
	c.refreshRules()
	has("not old", "old")
	if p.asked.Load() != 0 {
		t.Error("asked for all the same")
	}
	through := begin(true, 48*time.Hour)
	c.refreshRules()
	has("old", "example.com\nexample.org\n")
	if through.Load() == 0 || app.Protected.Load() != 0 {
		t.Error("not through the server")
	}
	p.says(200, "<html>sign in</html>")
	begin(true, 48*time.Hour)
	c.refreshRules()
	asked := p.asked.Load()
	c.refreshRules() // at once
	if p.asked.Load() != asked {
		t.Error("asked again right after a failure")
	}
	has("a page", "old")
}
