package client

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"runtime/debug"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"vair/mobile/internal/check"
	"vair/mobile/internal/engine"
	"vair/mobile/internal/fetch"
	"vair/mobile/internal/lists"
	"vair/mobile/internal/phone"
	"vair/mobile/internal/testworld"
)

func newClient(t *testing.T) (*Client, *testworld.Phone) {
	app := &testworld.Phone{}
	c, err := Open(folder(t), "0", app)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = debug.SetCrashOutput(nil, debug.CrashOptions{}) }) // or Windows does not let the folder go
	t.Cleanup(func() { c.blame.Close() })
	c.NetworkChanged(phone.Network{ID: 1, Name: "wlan0", Index: 7})
	t.Cleanup(c.Disconnect)
	return c, app
}

// folder is a client's. A subscription may still be loading when the test is
// over, and write there while it is removed.
func folder(t *testing.T) string {
	dir, err := os.MkdirTemp("", "vair")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		for range 100 {
			if err = os.RemoveAll(dir); err == nil {
				return
			}
			time.Sleep(50 * time.Millisecond)
		}
		t.Error(err)
	})
	return dir
}

// panel is a subscription's site. It counts who comes.
type panel struct {
	*httptest.Server
	asked atomic.Int32
	mu    sync.Mutex
	body  string
	code  int
	hold  chan struct{} // the answer waits for it, when set
}

func newPanel(t *testing.T, encrypted bool) *panel {
	p := &panel{code: 200, body: trojan("192.0.2.1", "A") + "\n" + trojan("192.0.2.2", "B")}
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p.asked.Add(1)
		p.mu.Lock()
		body, code, hold := p.body, p.code, p.hold
		p.mu.Unlock()
		if hold != nil {
			select {
			case <-hold:
			case <-r.Context().Done():
			}
		}
		w.Header().Set("Subscription-Userinfo", "upload=1; download=2; total=10; expire=1893456000")
		w.Header().Set("Profile-Title", "Panel")
		w.WriteHeader(code)
		_, _ = w.Write([]byte(body))
	})
	if encrypted {
		p.Server = httptest.NewTLSServer(h)
		fetch.Roots = x509.NewCertPool()
		fetch.Roots.AddCert(p.Certificate())
		t.Cleanup(func() { fetch.Roots = nil })
	} else {
		p.Server = httptest.NewServer(h)
	}
	t.Cleanup(p.Close)
	return p
}

func (p *panel) says(code int, body string) {
	p.mu.Lock()
	p.code, p.body = code, body
	p.mu.Unlock()
}

func trojan(host, name string) string { return "trojan://p@" + host + ":443?sni=example.com#" + name }

func until(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for range 500 {
		if ok() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("not in 5 seconds: %s", what)
}

// connected puts the client into a connection without engines: whatever goes
// through the server is counted.
func (c *Client) connected(t *testing.T, up bool) (through *atomic.Int32) {
	through = new(atomic.Int32)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { <-ctx.Done(); close(done) }()
	c.mu.Lock()
	c.stop, c.done = cancel, done
	c.startAnew()
	c.mu.Unlock()
	if up {
		d := fetch.Dial(func(ctx context.Context, network, addr string) (net.Conn, error) {
			through.Add(1)
			return new(net.Dialer).DialContext(ctx, network, addr)
		})
		c.up.Store(&d)
	}
	return through
}

func (c *Client) loading(id string) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.busy[id].loading
}

func (c *Client) state(id string) lists.List { l, _ := c.lists.Get(id); return l }

// Without a connection the user's word is enough to load a subscription from the
// phone's own address. During one it goes through the server and in no other way.
func TestHowASubscriptionIsAskedFor(t *testing.T) {
	p := newPanel(t, true)
	c, app := newClient(t)
	added, err := c.Add(p.URL + "/sub/secret-token\n")
	if err != nil || len(added.Subscriptions) != 1 {
		t.Fatalf("%+v %v", added, err)
	}
	id := added.Subscriptions[0]
	until(t, "loaded", func() bool { return len(c.lists.Servers(id)) == 2 && !c.loading(id) })
	if app.Protected.Load() == 0 {
		t.Error("the direct request was not kept out of the tunnel")
	}
	if l := c.state(id); l.About().Total != 10 || l.Title() != "Panel" || l.Sources[0].Problem != "" {
		t.Errorf("%+v", l)
	}
	if shown := c.Lists(); strings.Contains(shown, "secret-token") || !strings.Contains(shown, `"used":3`) {
		t.Errorf("the window is given %s", shown)
	}

	// Connected, but the server does not answer: nobody is asked.
	asked, protected := p.asked.Load(), app.Protected.Load()
	c.connected(t, false)
	c.Refresh(id)
	until(t, "refused", func() bool { return c.state(id).Sources[0].Problem == errNotConnected.Error() && !c.loading(id) })
	if p.asked.Load() != asked || app.Protected.Load() != protected {
		t.Error("asked around the tunnel")
	}

	// It answers: what the user wanted is loaded, through it.
	p.says(200, trojan("192.0.2.3", "C"))
	c.Disconnect()
	through := c.connected(t, true)
	c.refreshDue()
	if got := c.lists.Servers(id); len(got) != 1 || got[0].Name != "C" || through.Load() == 0 || app.Protected.Load() != protected {
		t.Errorf("%d servers, %d through the server, %d around it", len(got), through.Load(), app.Protected.Load()-protected)
	}
	asked = p.asked.Load()
	c.refreshDue() // it was loaded just now
	if p.asked.Load() != asked {
		t.Error("loaded again at once")
	}

	// A failure keeps the servers.
	p.says(502, "")
	c.Refresh(id)
	until(t, "failed", func() bool { return c.state(id).Sources[0].Problem == "HTTP 502" && !c.loading(id) })
	p.says(200, "<html>sign in</html>")
	c.Refresh(id)
	until(t, "a page", func() bool { return c.state(id).Sources[0].Problem == errNoServers.Error() && !c.loading(id) })
	if len(c.lists.Servers(id)) != 1 {
		t.Error("the servers are gone")
	}
	if log := strings.Join(app.Lines, "\n"); strings.Contains(log, "secret-token") || !strings.Contains(log, "HTTP 502") {
		t.Errorf("the log: %s", log)
	}
}

// Nobody on the way may read or change an address without encryption: it waits
// for the server.
func TestAPlainAddressGoesOnlyThroughTheServer(t *testing.T) {
	p := newPanel(t, false)
	c, _ := newClient(t)
	added, err := c.Add(p.URL + "/sub")
	if err != nil {
		t.Fatal(err)
	}
	id := added.Subscriptions[0]
	until(t, "refused", func() bool { return c.state(id).Sources[0].Problem == errPlainAddress.Error() })
	if p.asked.Load() != 0 {
		t.Fatal("asked in the clear")
	}
	c.connected(t, true)
	c.refreshDue()
	if len(c.lists.Servers(id)) != 2 {
		t.Error("not loaded through the server")
	}
}

// A download that has begun around the tunnel does not go on once the user has
// pressed Connect.
func TestConnectEndsWhatWentAround(t *testing.T) {
	p := newPanel(t, true)
	p.hold = make(chan struct{})
	c, app := newClient(t)
	added, err := c.Add(p.URL + "/sub")
	if err != nil {
		t.Fatal(err)
	}
	id := added.Subscriptions[0]
	until(t, "asked", func() bool { return p.asked.Load() == 1 })
	c.Connect() // the app has no tunnel to give: it goes no further
	until(t, "ended", func() bool { return !strings.Contains(c.Lists(), `"loading":true`) })
	if l := c.state(id); l.Sources[0].Problem != "" || !l.Sources[0].Tried.IsZero() {
		t.Errorf("held against the subscription: %+v", l)
	}
	until(t, "told", func() bool { app.Mu.Lock(); defer app.Mu.Unlock(); return len(app.States) > 0 })
	app.Mu.Lock()
	defer app.Mu.Unlock()
	if app.States[0] != "failed [] no tunnel in a test" {
		t.Errorf("%q", app.States)
	}
}

func TestWhatATextHolds(t *testing.T) {
	clash := "proxies:\n  - {name: C, type: trojan, server: 192.0.2.3, port: 443, password: p}\n"
	for name, c := range map[string]struct {
		text                 string
		servers, known, subs int
	}{
		"a link":             {trojan("192.0.2.1", "A"), 1, 0, 0},
		"two run together":   {trojan("192.0.2.1", "A") + trojan("192.0.2.2", "B"), 2, 0, 0},
		"one twice":          {trojan("192.0.2.1", "A") + "\n" + trojan("192.0.2.1", "B"), 1, 1, 0},
		"Clash":              {clash, 1, 0, 0},
		"a subscription":     {"http://192.0.2.9/sub", 0, 0, 1},
		"both":               {"http://192.0.2.9/sub\r\n" + trojan("192.0.2.1", "A") + "\r\n", 1, 0, 1},
		"an HTTP proxy":      {"http://user:pass@192.0.2.9:8080", 1, 0, 0},
		"nothing of the two": {"hello", 0, 0, 0},
	} {
		t.Run(name, func(t *testing.T) {
			cl, _ := newClient(t)
			got, err := cl.Add(c.text)
			if err != nil || got.Servers != c.servers || got.Known != c.known || len(got.Subscriptions) != c.subs {
				t.Errorf("%+v %v", got, err)
			}
		})
	}
}

// serve is a VPN server here, and a page only it can reach.
func serve(t *testing.T) (link string) {
	const name = "page.example.com"
	page := testworld.PageAt(t, "127.0.0.1", testworld.FreePort(t), 204)
	real := check.Pages
	check.Pages = []string{fmt.Sprintf("http://%s:%d/", name, page)}
	t.Cleanup(func() { check.Pages = real })
	s := testworld.Server{Addr: "127.0.0.1", Shadowsocks: testworld.FreePort(t), Name: name, IP: "127.0.0.1"}
	s.Run(t)
	return s.ShadowsocksLink("works")
}

// The fastest server of a list is found among those that do not answer, and they
// go behind the others.
func TestTheFastestIsPicked(t *testing.T) {
	works := serve(t)
	c, _ := newClient(t)
	var links []string
	for i := range measuring.some + 2 { // the one that works is not among the first
		links = append(links, testworld.Server{Addr: "127.0.0.1", Shadowsocks: testworld.FreePort(t)}.ShadowsocksLink(fmt.Sprint("dead", i)))
	}
	if _, err := c.Add(strings.Join(append(links, works, "trojan://nothing"), "\n")); err != nil {
		t.Fatal(err)
	}
	if _, err := c.lists.Choose(lists.Own, ""); err != nil {
		t.Fatal(err)
	}
	s, err := c.pick(context.Background())
	if err != nil || s.Name != "works" {
		t.Fatalf("%q %v", s.Name, err)
	}
	if first := c.lists.Ranked(false, lists.Own)[0]; first.Name != "works" || first.Ms == 0 {
		t.Errorf("the first now is %+v", first)
	}
	var shown []serverView
	if err := json.Unmarshal([]byte(c.Servers(lists.Own)), &shown); err != nil {
		t.Fatal(err)
	}
	if !shown[0].Tested || shown[0].Ms != 0 || shown[0].Problem == "" || !shown[len(shown)-1].Broken {
		t.Errorf("%+v", shown)
	}

	// With none that answers it says so, and a choice by hand is not tested.
	c2, _ := newClient(t)
	_, _ = c2.Add(links[0])
	if s, err := c2.pick(context.Background()); err != nil || s.Name != "dead0" {
		t.Errorf("chosen by hand: %q %v", s.Name, err)
	}
	_, _ = c2.lists.Choose(lists.Own, "")
	if _, err := c2.pick(context.Background()); err != errNoneAnswers {
		t.Errorf("%v", err)
	}
}

// A test says nothing of a server when it was cut short, or when the phone lost
// its network.
func TestATestIsStopped(t *testing.T) {
	works := serve(t)
	c, app := newClient(t)
	if _, err := c.Add(works); err != nil {
		t.Fatal(err)
	}
	measured := func() bool { return !c.lists.Servers(lists.Own)[0].Tested.IsZero() }
	quiet := func() bool { return !strings.Contains(c.Lists(), `"testing":true`) }
	c.Check(lists.Own, "", Wanted{})
	c.StopTest(lists.Own)
	until(t, "stopped", quiet)
	if measured() {
		t.Error("measured after all")
	}
	c.NetworkChanged(phone.Network{Index: -1})
	app.Refuse.Store(true)
	c.Check(lists.Own, "", Wanted{})
	until(t, "ended", quiet)
	if measured() {
		t.Error("held against the server")
	}
	app.Refuse.Store(false)
	c.NetworkChanged(phone.Network{ID: 2, Name: "wlan0", Index: 7})
	c.Check(lists.Own, "", Wanted{})
	until(t, "ended", quiet)
	if s := c.lists.Servers(lists.Own)[0]; s.Ms == 0 {
		t.Errorf("%+v", s)
	}
	until(t, "the window is told", func() bool { app.Mu.Lock(); defer app.Mu.Unlock(); return app.Changes > 0 })
}

// The server the phone is connected to is asked over the connection, and left
// alone while it is being connected to.
func TestTheServerInUseIsAskedOverTheConnection(t *testing.T) {
	works := serve(t)
	c, app := newClient(t)
	if _, err := c.Add(works); err != nil {
		t.Fatal(err)
	}
	s := c.lists.Servers(lists.Own)[0]
	c.opened.Store(c.session(&engine.Running{}, lists.Placed{Server: s, List: lists.Own}))
	before := app.Protected.Load()
	if err := c.through(context.Background(), nil, lists.Placed{Server: s, List: lists.Own}, nil); err != errInUse {
		t.Errorf("being connected to: %v", err)
	}
	if app.Protected.Load() != before {
		t.Error("another connection to the server")
	}
	c.opened.Store(nil)
}
