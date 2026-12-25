package core

import (
	"errors"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"vair/helper/api"

	"vair/internal/osutil"
	"vair/internal/tunclient"

	"vair/internal/killswitch"
)

// fakeService stands in for the Windows helper service on the far end of a
// pipe: it answers every request and records what it was asked.
type fakeService struct {
	mu                  sync.Mutex
	ops                 []string
	persistent, session bool
	refuse              bool // the next requests are turned down
	down                bool // nobody answers
	conns               []net.Conn
}

func (f *fakeService) record(r *api.Request) string {
	var b strings.Builder
	b.WriteString(string(r.Op))
	switch r.Op {
	case api.OpPersistentBlock, api.OpSessionBlock:
		if r.Enable {
			b.WriteString(":on")
		} else {
			b.WriteString(":off")
		}
		if r.KeepBlock {
			b.WriteString(":keep")
		}
		if r.AllowLAN {
			b.WriteString(":lan")
		}
	case api.OpFirewall:
		b.WriteString(":" + itoa(r.RemotePort) + "," + itoa(r.LANHTTPPort) + "," + itoa(r.LANSocksPort))
	case api.OpKillSwitch:
		if r.KillSwitch {
			b.WriteString(":on")
		} else {
			b.WriteString(":off")
		}
	}
	return b.String()
}

func (f *fakeService) serve(nc net.Conn) {
	c := api.NewConn(nc)
	for {
		r, err := c.ReadRequest()
		if err != nil {
			return
		}
		f.mu.Lock()
		if r.Op != api.OpHello && r.Op != api.OpStatus {
			f.ops = append(f.ops, f.record(r))
		}
		switch r.Op {
		case api.OpPersistentBlock:
			f.persistent = r.Enable
		case api.OpSessionBlock:
			if !f.refuse {
				f.session = r.Enable || r.KeepBlock
			}
		case api.OpKillSwitch:
			if !r.KillSwitch {
				f.session = false
			}
		}
		resp := &api.Response{ID: r.ID, OK: true, Protocol: api.ProtocolVersion,
			Block: &api.BlockState{Persistent: f.persistent, Known: true, Session: f.session}}
		if f.refuse {
			resp.OK, resp.Error = false, "refused"
		}
		f.mu.Unlock()
		c.WriteResponse(resp) //nolint:errcheck
	}
}

func (f *fakeService) took() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.ops...)
}

// withFakeService puts the app on the service's paths, its control connection
// talking to a stand-in.
func withFakeService(t *testing.T) *fakeService {
	t.Helper()
	f := &fakeService{}
	h, err := f.dial()
	if err != nil {
		t.Fatal(err)
	}
	// Never the machine's own service.
	restore := tunclient.SetDialForTest(f.dial)
	tunclient.SetInstalledForTest(true)
	tunclient.SetControlForTest(h)
	t.Cleanup(func() {
		killswitch.ForgetForTest()
		f.mu.Lock()
		f.down = true
		f.mu.Unlock()
		tunclient.SetInstalledForTest(false)
		tunclient.SetControlForTest(nil)
		f.hangUp()
		restore()
	})
	return f
}

// dial is a new connection to the stand-in.
func (f *fakeService) dial() (*tunclient.Client, error) {
	f.mu.Lock()
	if f.down {
		f.mu.Unlock()
		return nil, errors.New("the service is down")
	}
	a, b := net.Pipe()
	f.conns = append(f.conns, b)
	f.mu.Unlock()
	go f.serve(b)
	return tunclient.New(a)
}

func (f *fakeService) hangUp() {
	f.mu.Lock()
	conns := f.conns
	f.conns = nil
	f.mu.Unlock()
	for _, c := range conns {
		c.Close()
	}
}

// crash ends every connection. The block stays, as the filters of a service that
// died do; nobody answers until back.
func (f *fakeService) crash() {
	f.mu.Lock()
	f.down = true
	f.mu.Unlock()
	f.hangUp()
}

func (f *fakeService) back() {
	f.mu.Lock()
	f.down = false
	f.mu.Unlock()
}

func (f *fakeService) holds() bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.session
}

func eventually(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for end := time.Now().Add(10 * time.Second); !ok(); time.Sleep(5 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatalf("not in time: %s", what)
		}
	}
}

// The service goes away under a tunnel: the session ends with the reason, and
// its block is shown until the service, back again, says what became of it.
func TestAServiceThatDiesEndsTheTunnel(t *testing.T) {
	t.Cleanup(killswitch.AskOftenForTest())
	lose := func(t *testing.T) *fakeService {
		f := withFakeService(t)
		connectedFixture(t, "")
		h, err := f.dial()
		if err != nil {
			t.Fatal(err)
		}
		if _, err := h.StartTUN([]byte("{}"), tunclient.Blocks{KillSwitch: true}, nil); err != nil {
			t.Fatal(err)
		}
		f.mu.Lock()
		f.session = true
		f.mu.Unlock()
		state.conn.mu.Lock()
		state.conn.tunRemote = h
		state.conn.mu.Unlock()
		f.crash()
		eventually(t, "the session ends", func() bool { return state.conn.snap().Status == ConnError })
		if why := state.conn.snap().ErrMsg; !strings.Contains(why, "connection to the Vair service was lost") {
			t.Errorf("the reason is %q", why)
		}
		if !killswitch.SessionHeld() {
			t.Error("the block stands and is not shown")
		}
		return f
	}
	t.Run("released while the service is away", func(t *testing.T) {
		f := lose(t)
		killswitch.ReleaseSession()
		if !killswitch.SessionHeld() {
			t.Error("nobody took it down, and it is no longer shown")
		}
		f.back()
		killswitch.ReleaseSession()
		if killswitch.SessionHeld() || f.holds() {
			t.Error("still there after the release")
		}
	})
	t.Run("the service let it go", func(t *testing.T) {
		f := lose(t)
		f.mu.Lock()
		f.session = false
		f.mu.Unlock()
		f.back()
		eventually(t, "the block is no longer shown", func() bool { return !killswitch.SessionHeld() })
	})
}

// Under a proxy session the block is asked for again as soon as the service is
// back, with what it was put up with; not after the session has ended.
func TestTheProxyBlockIsAskedForAgain(t *testing.T) {
	t.Cleanup(killswitch.AskOftenForTest())
	f := withFakeService(t)
	if _, err := killswitch.EngageProxy(killswitch.Policy{LAN: true}); err != nil {
		t.Fatal(err)
	}
	f.crash()
	if !killswitch.SessionHeld() {
		t.Error("not shown while the service is away")
	}
	f.back()
	eventually(t, "asked again", func() bool { return len(f.took()) == 2 })
	if got := strings.Join(f.took(), " "); got != "session_block:on:lan session_block:on:lan" {
		t.Errorf("the service was asked %q", got)
	}
	killswitch.ReleaseSession()
	if killswitch.SessionHeld() || f.holds() {
		t.Error("still there after the release")
	}
	asked := len(f.took())
	f.crash()
	f.back()
	time.Sleep(50 * time.Millisecond)
	if n := len(f.took()); n != asked {
		t.Errorf("asked %d more times with no session", n-asked)
	}
}

// A proxy session's block the service did not take down still stands: the
// window goes on saying so, and the next release asks again.
func TestAProxyBlockTheServiceKeptIsStillHeld(t *testing.T) {
	f := withFakeService(t)
	refuse := func(yes bool) {
		f.mu.Lock()
		f.refuse = yes
		f.mu.Unlock()
	}
	if _, err := killswitch.EngageProxy(killswitch.Policy{}); err != nil {
		t.Fatal(err)
	}
	refuse(true)
	killswitch.ReleaseSession()
	if !killswitch.SessionHeld() {
		t.Error("the service refused to take the block down and it is no longer shown")
	}
	refuse(false)
	killswitch.ReleaseSession()
	if killswitch.SessionHeld() || f.session {
		t.Error("the block was not taken down the second time")
	}
}

// With the service installed, the persistent block is the service's to put up
// and take down, and the app asks — telling it only whether the local network
// may pass; the service builds the rest from its own installation.
func TestThePersistentBlockGoesThroughTheService(t *testing.T) {
	f := withFakeService(t)
	settingsMu.Lock()
	prev := appSettings
	appSettings.BlockLAN = false
	settingsMu.Unlock()
	old := osutil.SetAppRootForTest(t.TempDir())
	t.Cleanup(func() {
		settingsMu.Lock()
		appSettings = prev
		settingsMu.Unlock()
		osutil.SetAppRootForTest(old)
	})
	if err := killswitch.Engage("", currentBlockPolicy()); err != nil {
		t.Fatal(err)
	}
	if gap := killswitch.Gap(); gap != "" || !killswitch.FiltersPresent() {
		t.Errorf("not in place after the service put it up: %q", gap)
	}
	killswitch.Release()
	if got := strings.Join(f.took(), " "); got != "persistent_block:on:lan persistent_block:off" {
		t.Errorf("the service was asked %q", got)
	}
	if !killswitch.Available() {
		t.Error("with the service the blocks are available without administrator rights")
	}
	if !tunAvailable() {
		t.Error("with the service TUN is available without administrator rights")
	}
}

// The proxy kill-switch's block: up, handed over at a switch, and taken down at
// a disconnect even though it was handed over.
func TestTheProxyBlockGoesThroughTheService(t *testing.T) {
	f := withFakeService(t)
	settingsMu.Lock()
	prev := appSettings
	appSettings.BlockLAN = false
	settingsMu.Unlock()
	t.Cleanup(func() { settingsMu.Lock(); appSettings = prev; settingsMu.Unlock() })

	if handled, err := killswitch.EngageProxy(currentBlockPolicy()); !handled || err != nil {
		t.Fatalf("handled=%v err=%v", handled, err)
	}
	if !killswitch.SessionHeld() {
		t.Error("the block is not reported as held")
	}
	killswitch.HandOver()
	if !killswitch.SessionHeld() {
		t.Error("a handed-over block is still standing for its grace")
	}
	killswitch.ReleaseSession()
	got := strings.Join(f.took(), " ")
	if got != "session_block:on:lan session_block:off:keep kill_switch:off" {
		t.Errorf("the service was asked %q", got)
	}
}

// The firewall rules: the service takes the whole set, so each change sends
// what the app last asked for, both rules together.
func TestFirewallRulesGoThroughTheService(t *testing.T) {
	f := withFakeService(t)
	t.Cleanup(func() { ServiceFirewallLAN(0, 0) })
	ServiceFirewallRemote(19876)
	ServiceFirewallLAN(10819, 10818)
	ServiceFirewallRemote(0)
	got := strings.Join(f.took(), " ")
	if got != "firewall:19876,0,0 firewall:19876,10819,10818 firewall:0,10819,10818" {
		t.Errorf("the service was asked %q", got)
	}
}
