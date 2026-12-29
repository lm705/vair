package main

import (
	"cmp"
	"encoding/json"
	"errors"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"vair/helper/api"
	"vair/helper/dpirun"
	"vair/helper/wfp"
	"vair/helper/winsys"
)

// ── fakes ────────────────────────────────────────────────────────────────────

type fakeEngine struct {
	mu      sync.Mutex
	run     bool
	iface   string
	fail    error
	starts  int
	stops   int
	onExit  func()
	lastCfg []byte
	during  func(iface string) // called as a start begins, outside the lock
}

func (e *fakeEngine) start(cfg []byte, iface string, _ func(api.LogLine), onExit func()) error {
	if e.during != nil {
		e.during(iface)
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	e.starts++
	if e.fail != nil {
		return e.fail
	}
	e.run, e.iface, e.onExit, e.lastCfg = true, iface, onExit, cfg
	return nil
}
func (e *fakeEngine) stop() {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.run {
		e.stops++
	}
	e.run = false
}
func (e *fakeEngine) running() bool { e.mu.Lock(); defer e.mu.Unlock(); return e.run }
func (e *fakeEngine) status() api.Status {
	e.mu.Lock()
	defer e.mu.Unlock()
	return api.Status{Running: e.run, Iface: e.iface}
}

// die is the engine exiting on its own.
func (e *fakeEngine) die() {
	e.mu.Lock()
	e.run = false
	f := e.onExit
	e.mu.Unlock()
	if f != nil {
		f()
	}
}

type fakeSystem struct {
	mu         sync.Mutex
	events     []string // "open:<tunnel>", "close:<tunnel>", "persist", "unpersist", …
	open       map[int]bool
	next       int
	persistent bool
	legacy     bool
	openErr    error
	tunnelErr  error              // refuses the blocks that name a tunnel
	asked      []wfp.BlockOptions // every session block put up
	ipv6       []wfp.BlockOptions // the IPv6 blocks standing
	left       bool               // a block of a service that died
	ports      []string

	names     string   // the server names are held for
	namesSeen []string // every change of it

	hiddenGuard  *winsys.Guard
	onEngineRule func()
}

func (f *fakeSystem) note(e string) { f.mu.Lock(); f.events = append(f.events, e); f.mu.Unlock() }
func (f *fakeSystem) openSessionBlock(o wfp.BlockOptions) (func(), error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.openErr != nil {
		return nil, f.openErr
	}
	if f.tunnelErr != nil && o.Tunnel != 0 {
		return nil, f.tunnelErr
	}
	if f.open == nil {
		f.open = map[int]bool{}
	}
	f.next++
	id := f.next
	f.open[id] = true
	f.asked = append(f.asked, o)
	f.events = append(f.events, "open:"+itoa(int(o.Tunnel)))
	var once sync.Once
	return func() {
		once.Do(func() {
			f.mu.Lock()
			delete(f.open, id)
			f.events = append(f.events, "close:"+itoa(int(o.Tunnel)))
			f.mu.Unlock()
		})
	}, nil
}
func (f *fakeSystem) openIPv6Block(o wfp.BlockOptions) (func(), error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := cmp.Or(f.openErr, f.tunnelErr); err != nil {
		return nil, err
	}
	f.ipv6 = append(f.ipv6, o)
	return func() {
		f.mu.Lock()
		defer f.mu.Unlock()
		f.ipv6 = slices.DeleteFunc(f.ipv6, func(b wfp.BlockOptions) bool { return b.Tunnel == o.Tunnel })
	}, nil
}
func (f *fakeSystem) ipv6Blocks() []wfp.BlockOptions {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.ipv6)
}
func (f *fakeSystem) wfpInventory() (*api.WFPInventory, error) {
	return &api.WFPInventory{Sublayers: []api.WFPSublayer{{Name: "Vair kill-switch", Weight: 0xffff, Filters: 3}}}, nil
}
func (f *fakeSystem) standing() int { f.mu.Lock(); defer f.mu.Unlock(); return len(f.open) }
func (f *fakeSystem) leftSessionBlock() (func(), error) {
	f.mu.Lock()
	left := f.left
	f.mu.Unlock()
	if !left {
		return nil, nil
	}
	return f.openSessionBlock(wfp.BlockOptions{Tunnel: 7})
}
func (f *fakeSystem) installPersistent(wfp.BlockOptions) error {
	f.mu.Lock()
	f.persistent = true
	f.mu.Unlock()
	f.note("persist")
	return nil
}
func (f *fakeSystem) removePersistent() error {
	f.mu.Lock()
	f.persistent = false
	f.mu.Unlock()
	f.note("unpersist")
	return nil
}
func (f *fakeSystem) persistentPresent() (bool, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.persistent, true
}
func (f *fakeSystem) luid(iface string) (uint64, error) {
	if !strings.HasPrefix(iface, "vair-") {
		return 0, errors.New("no such adapter")
	}
	n := 0
	for _, c := range iface[5:] {
		n = n*10 + int(c-'0')
	}
	return uint64(n), nil
}
func (f *fakeSystem) setNames(server, how string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if how != "" && f.names == "" {
		return // nothing held
	}
	f.names, f.namesSeen = server, append(f.namesSeen, server+how)
}
func (f *fakeSystem) holdNames(server string) error { f.setNames(server, ""); return nil }
func (f *fakeSystem) releaseNames(after time.Duration) {
	if after > 0 {
		f.setNames("", "let go soon")
	} else {
		f.setNames("", "let go")
	}
}
func (f *fakeSystem) forgetNames() {}
func (f *fakeSystem) heldNames() (now string, seen []string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.names, slices.Clone(f.namesSeen)
}
func (f *fakeSystem) legacyPresent() bool { f.mu.Lock(); defer f.mu.Unlock(); return f.legacy }
func (f *fakeSystem) releaseLegacy() error {
	f.mu.Lock()
	f.legacy = false
	f.mu.Unlock()
	f.note("legacy-released")
	return nil
}
func (f *fakeSystem) engineRule(string, string) error {
	f.note("engine-rule")
	if f.onEngineRule != nil {
		f.onEngineRule()
	}
	return nil
}
func (f *fakeSystem) removeEngineRule(string) { f.note("engine-rule-removed") }
func (f *fakeSystem) sweepAdapters(string)    {}
func (f *fakeSystem) ghostSweep([]string)     {}
func (f *fakeSystem) removeHidden(g winsys.Guard) winsys.HiddenResult {
	f.mu.Lock()
	f.hiddenGuard = &g
	f.mu.Unlock()
	return winsys.HiddenResult{}
}
func (f *fakeSystem) remoteRule(port int, program string) {
	f.mu.Lock()
	f.ports = append(f.ports, "remote:"+itoa(port)+":"+filepath.Base(program))
	f.mu.Unlock()
}
func (f *fakeSystem) removeRemoteRule() { f.note("remote-removed") }
func (f *fakeSystem) lanRule(h, s int, programs ...string) {
	f.mu.Lock()
	f.ports = append(f.ports, "lan:"+itoa(h)+","+itoa(s)+":"+itoa(len(programs)))
	f.mu.Unlock()
}
func (f *fakeSystem) removeLANRule()                        { f.note("lan-removed") }
func (f *fakeSystem) removeProgramRules(...string) []string { return nil }

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b []byte
	for n > 0 {
		b = append([]byte{byte('0' + n%10)}, b...)
		n /= 10
	}
	return string(b)
}

// ── set-up ──────────────────────────────────────────────────────────────────

func testServer(t *testing.T) (*server, *fakeEngine, *fakeSystem) {
	t.Helper()
	dir := t.TempDir()
	p := paths{
		installDir: dir,
		engine:     filepath.Join(dir, "bin", "sing-box.exe"),
		xray:       filepath.Join(dir, "bin", "xray.exe"),
		app:        filepath.Join(dir, "Vair.exe"),
		winws2:     filepath.Join(dir, "bin", "winws2.exe"),
		dataDir:    filepath.Join(dir, "data"),
		ruleSetDir: filepath.Join(dir, "data", "rulesets"),
		configPath: filepath.Join(dir, "data", "tun.json"),
		statePath:  filepath.Join(dir, "data", "block.json"),
		zapretDir:  filepath.Join(dir, "data", "zapret"),
	}
	os.MkdirAll(p.ruleSetDir, 0o700) //nolint:errcheck
	eng, sys := &fakeEngine{}, &fakeSystem{}
	oldGrace, oldWait := handoverGrace, luidWait
	handoverGrace, luidWait = 150*time.Millisecond, 50*time.Millisecond
	t.Cleanup(func() { handoverGrace, luidWait = oldGrace, oldWait })
	srv := newServer(p, eng, sys)
	// Never the machine's own TCP settings from a test.
	srv.tcpts = dpirun.NewTCPTimestampsWith(filepath.Join(p.zapretDir, dpirun.TCPTSMarker),
		func() (bool, error) { return true, nil }, func(bool) error { return nil })
	return srv, eng, sys
}

// conn is a client of the test server: requests go through handle, answers and
// unsolicited frames come back on frames.
type conn struct {
	s      *session
	frames chan *api.Response
	close  func()
}

func connect(t *testing.T, srv *server, who client) *conn {
	t.Helper()
	a, b := net.Pipe()
	c := &conn{s: &session{c: api.NewConn(a), nc: a, who: who, greeted: true}, frames: make(chan *api.Response, 64)}
	go func() {
		bc := api.NewConn(b)
		for {
			r, err := bc.ReadResponse()
			if err != nil {
				close(c.frames)
				return
			}
			c.frames <- r
		}
	}()
	c.close = func() { a.Close(); b.Close() }
	t.Cleanup(c.close)
	return c
}

// do sends one request and returns its answer, skipping unsolicited frames.
func (c *conn) do(t *testing.T, srv *server, req *api.Request) *api.Response {
	t.Helper()
	req.ID = 7
	done := make(chan struct{})
	go func() { srv.handle(c.s, req); close(done) }()
	for {
		select {
		case r, ok := <-c.frames:
			if !ok {
				t.Fatal("connection closed")
			}
			if r.ID == 7 {
				<-done
				return r
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("no answer to %s", req.Op)
		}
	}
}

var (
	alice  = client{sid: "S-1-5-21-1-1001", user: `PC\alice`, sessionID: 1, integrity: integrityMedium}
	alice2 = client{sid: "S-1-5-21-1-1001", user: `PC\alice`, sessionID: 1, integrity: integrityMedium} // her other connection
	bob    = client{sid: "S-1-5-21-1-1002", user: `PC\bob`, sessionID: 2, integrity: integrityMedium}
	admin  = client{sid: "S-1-5-21-1-500", user: `PC\admin`, sessionID: 3, integrity: 0x3000, admin: true}
)

func tunConfig(iface string) json.RawMessage {
	return json.RawMessage(`{"inbounds":[{"type":"tun","interface_name":"` + iface + `","address":["172.19.0.1/30","fdfe:dcba:9876::1/126"],"stack":"system"}],"outbounds":[{"type":"direct","tag":"direct"}]}`)
}

// ── tests ────────────────────────────────────────────────────────────────────

// One tunnel per machine, and it is its owner's: another user can neither
// replace it nor stop it nor change its block. The same person on another of
// their connections can; an elevated administrator can take it over, and the
// owner is told.
func TestTheTunnelIsItsOwners(t *testing.T) {
	srv, eng, _ := testServer(t)
	a, a2, b, adm := connect(t, srv, alice), connect(t, srv, alice2), connect(t, srv, bob), connect(t, srv, admin)

	if r := a.do(t, srv, &api.Request{Op: api.OpStartTUN, Config: tunConfig("vair-11")}); !r.OK {
		t.Fatalf("start: %s", r.Error)
	}
	for _, op := range []*api.Request{
		{Op: api.OpStartTUN, Config: tunConfig("vair-12")},
		{Op: api.OpStop},
		{Op: api.OpKillSwitch, KillSwitch: true},
		{Op: api.OpPutRuleSet, Name: "geoip-ru.srs", Data: []byte("x")},
	} {
		if r := b.do(t, srv, op); r.OK || !strings.Contains(r.Error, `PC\alice`) {
			t.Errorf("bob's %s: ok=%v err=%q — another user drove alice's tunnel", op.Op, r.OK, r.Error)
		}
	}
	if st := b.do(t, srv, &api.Request{Op: api.OpStatus}).Status; st.Mine || st.Owner != `PC\alice` || !st.Running {
		t.Errorf("bob's status: %+v", st)
	}
	if r := a2.do(t, srv, &api.Request{Op: api.OpKillSwitch, KillSwitch: true}); !r.OK {
		t.Errorf("alice's second connection could not drive her own tunnel: %s", r.Error)
	}
	if r := adm.do(t, srv, &api.Request{Op: api.OpStartTUN, Config: tunConfig("vair-13")}); !r.OK {
		t.Fatalf("administrator take-over: %s", r.Error)
	}
	if eng.iface != "vair-13" {
		t.Errorf("engine runs %q after the take-over", eng.iface)
	}
	// The frame may still be on its way when the administrator has the answer.
	late := time.After(5 * time.Second)
	for told := false; !told; {
		select {
		case f, ok := <-a.frames:
			if !ok {
				t.Fatal("alice's connection closed before she was told")
			}
			told = f.Status != nil && !f.Status.Running
		case <-late:
			t.Fatal("alice was not told her tunnel was taken over")
		}
	}
}

// The owner gone — its process ended, its pipe closed — the tunnel goes at
// once, and the block stays for the grace, then goes.
func TestTheOwnerLeavingEndsTheTunnelAndHandsTheBlockOver(t *testing.T) {
	srv, eng, sys := testServer(t)
	a := connect(t, srv, alice)
	if r := a.do(t, srv, &api.Request{Op: api.OpStartTUN, Config: tunConfig("vair-21"), KillSwitch: true}); !r.OK {
		t.Fatalf("start: %s", r.Error)
	}
	if sys.standing() != 1 {
		t.Fatalf("%d blocks standing, want the tunnel's", sys.standing())
	}
	// What serve does when the pipe closes.
	srv.mu.Lock()
	owned := srv.owner == a.s
	srv.mu.Unlock()
	if !owned {
		t.Fatal("alice is not the owner")
	}
	srv.stopTunnel()
	srv.keepBlock()
	if eng.running() {
		t.Error("the tunnel outlived its owner")
	}
	if sys.standing() != 1 {
		t.Error("the block went at once — an app that crashed lets traffic out before it can come back")
	}
	time.Sleep(3 * handoverGrace)
	if sys.standing() != 0 {
		t.Error("the block outlived the grace with no session to take it over")
	}
}

// A tunnel's block that Windows refuses: the tunnel stays and the app hears what is
// missing. The block from before the engine, and the last tunnel's, are down at once:
// they would stop this tunnel.
func TestATunnelWhoseBlockIsRefused(t *testing.T) {
	srv, eng, sys := testServer(t)
	a := connect(t, srv, alice)
	start := func(iface string) *api.Status {
		t.Helper()
		r := a.do(t, srv, &api.Request{Op: api.OpStartTUN, Config: tunConfig(iface), KillSwitch: true, BlockIPv6: true})
		if !r.OK || !eng.running() {
			t.Fatalf("the tunnel did not stay: %+v", r)
		}
		return r.Status
	}
	refuse := func(err error) { sys.mu.Lock(); sys.tunnelErr = err; sys.mu.Unlock() }
	if st := start("vair-51"); st.BlockError != "" || st.IPv6Error != "" || sys.standing() != 1 {
		t.Fatalf("%+v, %d standing", st, sys.standing())
	}
	refuse(errors.New("refused"))
	if st := start("vair-52"); st.BlockError != "refused" || st.IPv6Error != "refused" || !st.Mine {
		t.Errorf("the app is told %+v", st)
	}
	if sys.standing() != 0 || srv.hasBlock() {
		t.Errorf("%d blocks stand in the way of the tunnel", sys.standing())
	}
	if r := a.do(t, srv, &api.Request{Op: api.OpKillSwitch, KillSwitch: true}); r.OK {
		t.Error("asked for again and refused, yet answered as put up")
	}
	refuse(nil)
	if r := a.do(t, srv, &api.Request{Op: api.OpKillSwitch, KillSwitch: true}); !r.OK || sys.standing() != 1 {
		t.Errorf("asked for again: %+v, %d standing", r, sys.standing())
	}
}

// The block of a service that died stands on when the service is back: for the
// grace, or until the next tunnel's is up.
func TestTheBlockOfAServiceThatDiedIsTakenOver(t *testing.T) {
	srv, _, sys := testServer(t)
	sys.left = true
	srv.startup()
	if sys.standing() != 1 || !srv.hasBlock() {
		t.Fatal("not taken over")
	}
	time.Sleep(3 * handoverGrace)
	if sys.standing() != 0 {
		t.Error("it stands past the grace with no session")
	}

	srv, _, sys = testServer(t)
	sys.left = true
	srv.startup()
	a := connect(t, srv, alice)
	if r := a.do(t, srv, &api.Request{Op: api.OpStartTUN, Config: tunConfig("vair-51"), KillSwitch: true}); !r.OK {
		t.Fatal(r.Error)
	}
	sys.mu.Lock()
	var blocks []string
	for _, e := range sys.events {
		if strings.HasPrefix(e, "open:") || strings.HasPrefix(e, "close:") {
			blocks = append(blocks, e)
		}
	}
	sys.mu.Unlock()
	if ev := strings.Join(blocks, " "); ev != "open:7 open:0 close:7 open:51 close:0" {
		t.Errorf("block events %q", ev)
	}

	srv, _, sys = testServer(t)
	srv.startup()
	if sys.standing() != 0 || srv.hasBlock() {
		t.Error("a block from nowhere")
	}
}

// A switch is a stop and a start; the new block is up before the old one
// comes down, so there is never a moment with no block — and a start that
// fails leaves the kept block for its grace instead of letting traffic out
// before the next candidate.
func TestASwitchNeverLeavesAGap(t *testing.T) {
	srv, _, sys := testServer(t)
	a := connect(t, srv, alice)
	a.do(t, srv, &api.Request{Op: api.OpStartTUN, Config: tunConfig("vair-31"), KillSwitch: true})
	if r := a.do(t, srv, &api.Request{Op: api.OpStop, KeepBlock: true}); !r.OK {
		t.Fatal(r.Error)
	}
	a.do(t, srv, &api.Request{Op: api.OpStartTUN, Config: tunConfig("vair-32"), KillSwitch: true})
	sys.mu.Lock()
	var blocks []string
	for _, e := range sys.events {
		if strings.HasPrefix(e, "open:") || strings.HasPrefix(e, "close:") {
			blocks = append(blocks, e)
		}
	}
	sys.mu.Unlock()
	// Each start puts a block with no tunnel up before its engine (0), and the
	// tunnel's replaces it; at every step the next is up before the last goes.
	if ev := strings.Join(blocks, " "); ev != "open:0 open:31 close:0 open:0 close:31 open:32 close:0" {
		t.Errorf("block events %q — the old block must come down only after the new one is up", ev)
	}

	srv2, eng2, sys2 := testServer(t)
	b := connect(t, srv2, bob)
	b.do(t, srv2, &api.Request{Op: api.OpStartTUN, Config: tunConfig("vair-41"), KillSwitch: true})
	b.do(t, srv2, &api.Request{Op: api.OpStop, KeepBlock: true})
	eng2.fail = errors.New("FATAL: no server")
	if r := b.do(t, srv2, &api.Request{Op: api.OpStartTUN, Config: tunConfig("vair-42"), KillSwitch: true}); r.OK || !strings.Contains(r.Error, "no server") {
		t.Fatalf("a failed start: ok=%v err=%q", r.OK, r.Error)
	}
	if sys2.standing() != 1 {
		t.Error("a failed start took the kept block down at once")
	}
}

// With the kill-switch the block is up before the engine starts: the seconds
// in which the engine reaches the server and the routes change are covered,
// and so is a connection opened before the connect. A first start that fails
// takes the block it put up down again, and without the kill-switch there is
// no block at any point.
func TestTheBlockIsUpBeforeTheEngine(t *testing.T) {
	srv, eng, sys := testServer(t)
	var during atomic.Int32
	eng.during = func(string) { during.Store(int32(sys.standing())) }
	a := connect(t, srv, alice)
	if r := a.do(t, srv, &api.Request{Op: api.OpStartTUN, Config: tunConfig("vair-51"), KillSwitch: true}); !r.OK {
		t.Fatal(r.Error)
	}
	if n := during.Load(); n != 1 {
		t.Errorf("blocks standing while the engine started: %d, want 1", n)
	}
	sys.mu.Lock()
	last, asked := sys.events[len(sys.events)-1], slices.Clone(sys.asked)
	sys.mu.Unlock()
	if len(asked) != 2 || !asked[0].Starting || asked[1].Starting || asked[1].Tunnel != 51 {
		t.Errorf("the blocks put up: %+v", asked)
	}
	if sys.standing() != 1 || last != "close:0" {
		t.Errorf("after the start: %d blocks, last event %q — want only the tunnel's, the first one closed", sys.standing(), last)
	}
	if r := a.do(t, srv, &api.Request{Op: api.OpStop}); !r.OK {
		t.Fatal(r.Error)
	}

	eng.fail = errors.New("FATAL: no server")
	if r := a.do(t, srv, &api.Request{Op: api.OpStartTUN, Config: tunConfig("vair-52"), KillSwitch: true}); r.OK {
		t.Fatal("a start the engine refused succeeded")
	}
	if sys.standing() != 0 {
		t.Error("a first start that failed left its block up")
	}

	eng.fail = nil
	during.Store(-1)
	if r := a.do(t, srv, &api.Request{Op: api.OpStartTUN, Config: tunConfig("vair-53"), KillSwitch: false}); !r.OK {
		t.Fatal(r.Error)
	}
	if n := during.Load(); n != 0 || sys.standing() != 0 {
		t.Errorf("without the kill-switch: %d blocks during the start, %d after", n, sys.standing())
	}
}

// A name asked while there is no tunnel is sent to the tunnel's own DNS server,
// where the next one answers it, for as long as the block stands and no longer.
func TestNamesWaitForTheNextTunnel(t *testing.T) {
	srv, eng, sys := testServer(t)
	var during atomic.Value
	eng.during = func(string) { now, _ := sys.heldNames(); during.Store(now) }
	a := connect(t, srv, alice)
	start := func(iface string, block bool) *api.Response {
		return a.do(t, srv, &api.Request{Op: api.OpStartTUN, Config: tunConfig(iface), KillSwitch: block})
	}
	start("vair-51", true)
	if during.Load() != "172.19.0.2" {
		t.Errorf("the engine started with names held for %q", during.Load())
	}
	if now, seen := sys.heldNames(); now != "" || len(seen) != 2 || seen[1] != "let go soon" {
		t.Errorf("with the tunnel up: held for %q, %q", now, seen)
	}

	a.do(t, srv, &api.Request{Op: api.OpStop, KeepBlock: true, TunnelFollows: true})
	if now, _ := sys.heldNames(); now != "172.19.0.2" {
		t.Errorf("between two tunnels names are held for %q", now)
	}
	eng.fail = errors.New("FATAL: no server")
	start("vair-52", true)
	if now, _ := sys.heldNames(); now != "172.19.0.2" || sys.standing() != 1 {
		t.Errorf("after a start that failed: names held for %q, %d blocks", now, sys.standing())
	}
	a.do(t, srv, &api.Request{Op: api.OpKillSwitch, KillSwitch: false}) // the user disconnects
	if now, _ := sys.heldNames(); now != "" {
		t.Error("names stay held after the block is gone")
	}

	sys.openErr = errors.New("refused")
	start("vair-52", true)
	if now, _ := sys.heldNames(); now != "" {
		t.Error("names are held with no block standing")
	}

	sys.openErr, eng.fail = nil, nil
	start("vair-53", true)
	a.do(t, srv, &api.Request{Op: api.OpStop, KeepBlock: true})
	if now, _ := sys.heldNames(); now != "" {
		t.Error("names are held with no tunnel coming")
	}
	a.do(t, srv, &api.Request{Op: api.OpStop, KeepBlock: true, TunnelFollows: true})
	start("vair-54", false)
	if during.Load() != "" {
		t.Error("names are held without the kill-switch")
	}
}

// The proxy's block has no tunnel to wait for.
func TestTheProxyBlockHoldsNoNames(t *testing.T) {
	srv, _, sys := testServer(t)
	a := connect(t, srv, alice)
	a.do(t, srv, &api.Request{Op: api.OpStartTUN, Config: tunConfig("vair-51"), KillSwitch: true})
	a.do(t, srv, &api.Request{Op: api.OpStop, KeepBlock: true, TunnelFollows: true})
	if r := a.do(t, srv, &api.Request{Op: api.OpSessionBlock, Enable: true}); !r.OK {
		t.Fatal(r.Error)
	}
	if now, _ := sys.heldNames(); now != "" {
		t.Errorf("names are held for %q", now)
	}
}

// A stop without keep_block — a disconnect — takes the block down now.
func TestADisconnectTakesTheBlockDownNow(t *testing.T) {
	srv, _, sys := testServer(t)
	a := connect(t, srv, alice)
	a.do(t, srv, &api.Request{Op: api.OpStartTUN, Config: tunConfig("vair-51"), KillSwitch: true})
	a.do(t, srv, &api.Request{Op: api.OpStop})
	if sys.standing() != 0 {
		t.Error("the block stayed after a disconnect")
	}
}

// The engine dying on its own: the owner is told, and the block is handed over.
func TestAnEngineThatDiesIsReported(t *testing.T) {
	srv, eng, sys := testServer(t)
	a := connect(t, srv, alice)
	a.do(t, srv, &api.Request{Op: api.OpStartTUN, Config: tunConfig("vair-61"), KillSwitch: true})
	eng.die()
	got := false
	deadline := time.After(2 * time.Second)
	for !got {
		select {
		case f := <-a.frames:
			got = f.Status != nil && !f.Status.Running
		case <-deadline:
			t.Fatal("the owner was not told the engine died")
		}
	}
	if sys.standing() != 1 {
		t.Error("the block went with the engine")
	}
	srv.mu.Lock()
	owner := srv.owner
	srv.mu.Unlock()
	if owner != nil {
		t.Error("a dead tunnel still has an owner")
	}
}

// Two connections of one account asking for a tunnel at the same moment are
// served one after the other: one engine at a time, the last one asked for is
// the one that runs, and one block stands with it.
func TestTwoStartsAtOnceAreServedInTurn(t *testing.T) {
	srv, eng, sys := testServer(t)
	a, b := connect(t, srv, alice), connect(t, srv, alice2)
	var inside, most atomic.Int32
	eng.during = func(string) {
		if n := inside.Add(1); n > most.Load() {
			most.Store(n)
		}
		time.Sleep(30 * time.Millisecond)
		inside.Add(-1)
	}
	var wg sync.WaitGroup
	for i, c := range []*conn{a, b, a, b} {
		// Each connection asks one thing at a time; the two ask at once.
		if i == 2 {
			wg.Wait()
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			if r := c.do(t, srv, &api.Request{Op: api.OpStartTUN, Config: tunConfig("vair-3" + itoa(i)), KillSwitch: true}); !r.OK {
				t.Errorf("start %d: %s", i, r.Error)
			}
		}()
	}
	wg.Wait()
	if most.Load() != 1 {
		t.Errorf("%d engines were being started at once", most.Load())
	}
	srv.mu.Lock()
	iface, owner := srv.iface, srv.owner
	srv.mu.Unlock()
	if owner == nil || iface != eng.status().Iface || !eng.running() {
		t.Errorf("the service holds %q, the engine runs %q", iface, eng.status().Iface)
	}
	if eng.stops != 3 {
		t.Errorf("%d engines were stopped for 4 starts, want 3", eng.stops)
	}
	if n := sys.standing(); n != 1 {
		t.Errorf("%d blocks stand, want the tunnel's", n)
	}
}

// An engine that dies while its start is still being finished — the inbound
// rule and the block take seconds — is a start that failed: no tunnel has an
// owner, and no block of it stands.
func TestAnEngineThatDiesDuringItsStartFailsIt(t *testing.T) {
	srv, eng, sys := testServer(t)
	a := connect(t, srv, alice)
	sys.onEngineRule = func() { go eng.die(); waitUntil(t, func() bool { return !eng.running() }) }
	r := a.do(t, srv, &api.Request{Op: api.OpStartTUN, Config: tunConfig("vair-81"), KillSwitch: true})
	if r.OK || !strings.Contains(r.Error, "stopped right after") {
		t.Fatalf("ok=%v err=%q", r.OK, r.Error)
	}
	srv.mu.Lock()
	owner, iface := srv.owner, srv.iface
	srv.mu.Unlock()
	if owner != nil || iface != "" {
		t.Errorf("a tunnel that is not there: owner %v, adapter %q", owner, iface)
	}
	if n := sys.standing(); n != 0 {
		t.Errorf("%d blocks stand over no tunnel", n)
	}
}

// The news of an engine that died says nothing about the tunnel started after
// it.
func TestAnOldEnginesEndLeavesTheNewTunnel(t *testing.T) {
	srv, eng, _ := testServer(t)
	a := connect(t, srv, alice)
	if r := a.do(t, srv, &api.Request{Op: api.OpStartTUN, Config: tunConfig("vair-91")}); !r.OK {
		t.Fatal(r.Error)
	}
	eng.mu.Lock()
	old := eng.onExit
	eng.run = false // dead, and the service has not heard yet
	eng.mu.Unlock()
	if r := a.do(t, srv, &api.Request{Op: api.OpStartTUN, Config: tunConfig("vair-92")}); !r.OK {
		t.Fatal(r.Error)
	}
	old()
	srv.mu.Lock()
	owner, iface := srv.owner, srv.iface
	srv.mu.Unlock()
	if owner != a.s || iface != "vair-92" || !eng.running() {
		t.Errorf("the new tunnel is gone: owner %v, adapter %q, running %v", owner, iface, eng.running())
	}
}

func waitUntil(t *testing.T, ok func() bool) {
	t.Helper()
	for end := time.Now().Add(2 * time.Second); !ok(); time.Sleep(time.Millisecond) {
		if time.Now().After(end) {
			t.Error("waited too long")
			return
		}
	}
}

// The proxy kill-switch's block has no tunnel in it, and is the connection's.
func TestTheProxyBlockIsTheConnections(t *testing.T) {
	srv, _, sys := testServer(t)
	a, b := connect(t, srv, alice), connect(t, srv, bob)
	if r := a.do(t, srv, &api.Request{Op: api.OpSessionBlock, Enable: true, AllowLAN: true}); !r.OK || !r.Block.Session {
		t.Fatalf("proxy block: %+v", r)
	}
	sys.mu.Lock()
	ev := sys.events[len(sys.events)-1]
	sys.mu.Unlock()
	if ev != "open:0" {
		t.Errorf("the proxy block named a tunnel: %q", ev)
	}
	if r := b.do(t, srv, &api.Request{Op: api.OpSessionBlock}); r.OK {
		t.Error("another user took alice's block down")
	}
	if r := a.do(t, srv, &api.Request{Op: api.OpSessionBlock}); !r.OK || sys.standing() != 0 {
		t.Errorf("alice could not take her own block down: %+v", r)
	}
}

// The persistent block is its account's: another user cannot lift it, an
// administrator can, and a firewall block of 2.6.0 comes down only after ours
// is up.
func TestThePersistentBlockIsItsAccounts(t *testing.T) {
	srv, _, sys := testServer(t)
	sys.legacy = true
	a, b, adm := connect(t, srv, alice), connect(t, srv, bob), connect(t, srv, admin)
	if r := a.do(t, srv, &api.Request{Op: api.OpPersistentBlock, Enable: true}); !r.OK || !r.Block.Persistent {
		t.Fatalf("persistent block: %+v", r)
	}
	sys.mu.Lock()
	ev := strings.Join(sys.events, " ")
	sys.mu.Unlock()
	if !strings.Contains(ev, "persist legacy-released") {
		t.Errorf("events %q: the old block must come down after the new one stands", ev)
	}
	if p := loadPersisted(srv.p.statePath); !p.Persistent || p.OwnerSID != alice.sid {
		t.Errorf("record on disk: %+v", p)
	}
	if r := b.do(t, srv, &api.Request{Op: api.OpPersistentBlock}); r.OK || !strings.Contains(r.Error, `PC\alice`) {
		t.Errorf("bob lifted alice's block: ok=%v err=%q", r.OK, r.Error)
	}
	if r := adm.do(t, srv, &api.Request{Op: api.OpPersistentBlock}); !r.OK || r.Block.Persistent {
		t.Errorf("the administrator could not lift it: %+v", r)
	}
	if p := loadPersisted(srv.p.statePath); p.Persistent {
		t.Error("the record outlived the block")
	}
}

// The firewall request says ports, and only ports; the rules name this
// installation's programs.
func TestFirewallTakesPortsOnly(t *testing.T) {
	srv, _, sys := testServer(t)
	a := connect(t, srv, alice)
	for _, bad := range []*api.Request{
		{Op: api.OpFirewall, RemotePort: 80},
		{Op: api.OpFirewall, LANHTTPPort: 70000, LANSocksPort: 10808},
		{Op: api.OpFirewall, RemotePort: -1},
	} {
		if r := a.do(t, srv, bad); r.OK {
			t.Errorf("%+v accepted", bad)
		}
	}
	if r := a.do(t, srv, &api.Request{Op: api.OpFirewall, RemotePort: 19876, LANHTTPPort: 10819, LANSocksPort: 10818}); !r.OK {
		t.Fatal(r.Error)
	}
	sys.mu.Lock()
	got := strings.Join(sys.ports, " ")
	sys.mu.Unlock()
	if got != "remote:19876:Vair.exe lan:10819,10818:2" {
		t.Errorf("rules %q", got)
	}
}

// While one account's tunnel runs, another account's Vair does not close the
// ports it shares or open others.
func TestFirewallIsTheTunnelOwners(t *testing.T) {
	srv, _, sys := testServer(t)
	a, b, boss := connect(t, srv, alice), connect(t, srv, bob), connect(t, srv, admin)
	if r := a.do(t, srv, &api.Request{Op: api.OpStartTUN, Config: tunConfig("vair-14"), KillSwitch: true}); !r.OK {
		t.Fatal(r.Error)
	}
	if r := b.do(t, srv, &api.Request{Op: api.OpFirewall}); r.OK {
		t.Error("another account closed the ports")
	}
	sys.mu.Lock()
	for _, e := range sys.events {
		if e == "remote-removed" || e == "lan-removed" {
			t.Errorf("%s for another account", e)
		}
	}
	sys.mu.Unlock()
	for name, c := range map[string]*conn{"the owner": a, "an administrator": boss} {
		if r := c.do(t, srv, &api.Request{Op: api.OpFirewall}); !r.OK {
			t.Errorf("%s was refused: %s", name, r.Error)
		}
	}
}

// A rule-set goes into the service's own directory under a name that cannot
// express a path, and the answer says where.
func TestRuleSetsLandInTheServicesDirectory(t *testing.T) {
	srv, _, _ := testServer(t)
	a := connect(t, srv, alice)
	r := a.do(t, srv, &api.Request{Op: api.OpPutRuleSet, Name: "geosite-ru.srs", Data: []byte("SRS")})
	if !r.OK || r.Path != filepath.Join(srv.p.ruleSetDir, "geosite-ru.srs") {
		t.Fatalf("put: %+v", r)
	}
	for _, name := range []string{`..\x.srs`, "a/b.srs", "C:x.srs", "x.exe", ".srs", "CON.srs"} {
		if r := a.do(t, srv, &api.Request{Op: api.OpPutRuleSet, Name: name, Data: []byte("x")}); r.OK {
			t.Errorf("%q accepted", name)
		}
	}
	if r := a.do(t, srv, &api.Request{Op: api.OpPutRuleSet, Name: "big.srs", Data: make([]byte, api.MaxRuleSetBytes+1)}); r.OK {
		t.Error("an oversized set accepted")
	}
}

// What the service runs is what the validator passes: a configuration that
// names a file outside its directory never reaches the engine.
func TestAConfigTheValidatorRefusesNeverRuns(t *testing.T) {
	srv, eng, _ := testServer(t)
	a := connect(t, srv, alice)
	bad := json.RawMessage(`{"inbounds":[{"type":"tun","interface_name":"vair-1"}],"route":{"rule_set":[{"type":"local","path":"C:\\Users\\alice\\evil.srs"}]}}`)
	if r := a.do(t, srv, &api.Request{Op: api.OpStartTUN, Config: bad}); r.OK || !strings.Contains(r.Error, "config rejected") {
		t.Fatalf("ok=%v err=%q", r.OK, r.Error)
	}
	if eng.starts != 0 {
		t.Error("the engine was started with a refused configuration")
	}
}

// A connection that stops pinging loses its tunnel.
func TestALapsedLeaseEndsTheTunnel(t *testing.T) {
	srv, eng, _ := testServer(t)
	a := connect(t, srv, alice)
	if r := a.do(t, srv, &api.Request{Op: api.OpStartTUN, Config: tunConfig("vair-71"), LeaseSec: 1}); !r.OK {
		t.Fatal(r.Error)
	}
	deadline := time.Now().Add(5 * time.Second)
	for eng.running() && time.Now().Before(deadline) {
		time.Sleep(100 * time.Millisecond)
	}
	if eng.running() {
		t.Fatal("the tunnel outlived its lease")
	}
}

// Only the first request may be hello's; anything else first closes the door.
func TestHelloComesFirst(t *testing.T) {
	srv, _, _ := testServer(t)
	a, b := net.Pipe()
	defer a.Close()
	go func() {
		bc := api.NewConn(b)
		bc.WriteRequest(&api.Request{ID: 1, Op: api.OpStatus}) //nolint:errcheck
		r, err := bc.ReadResponse()
		if err != nil || r.OK || !strings.Contains(r.Error, "hello") {
			t.Errorf("status before hello: %+v %v", r, err)
		}
		b.Close()
	}()
	done := make(chan struct{})
	go func() { srv.serve(a, alice); close(done) }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("a client that skipped hello was not shut out")
	}
}

// An older Vair (2.7.x speaks protocol 5) run after a newer one installed the
// service: the helper answers in 5, so the app accepts it and TUN works, and a
// request from a later protocol is refused on that connection.
func TestHelloInAnOlderAppsProtocol(t *testing.T) {
	srv, _, _ := testServer(t)
	c := connect(t, srv, seat("alice", "S-1-5-21-a", 1))
	if r := c.do(t, srv, &api.Request{Op: api.OpHello, Protocol: 5}); !r.OK || r.Protocol != 5 {
		t.Fatalf("hello from a protocol-5 app: ok=%v protocol=%d, want 5", r.OK, r.Protocol)
	}
	if r := c.do(t, srv, &api.Request{Op: api.OpDPIStatus}); r.Error == "" {
		t.Error("a protocol-5 connection was answered a protocol-6 request")
	}
	if r := c.do(t, srv, &api.Request{Op: api.OpStatus}); r.Error != "" {
		t.Errorf("a protocol-5 request was refused: %s", r.Error)
	}

	cur := connect(t, srv, seat("alice", "S-1-5-21-a", 1))
	if r := cur.do(t, srv, &api.Request{Op: api.OpHello, Protocol: api.ProtocolVersion}); r.Protocol != api.ProtocolVersion {
		t.Fatalf("hello from this app: protocol %d, want %d", r.Protocol, api.ProtocolVersion)
	}
	if r := cur.do(t, srv, &api.Request{Op: api.OpDPIStatus}); r.Error != "" {
		t.Errorf("dpi_status refused on a current connection: %s", r.Error)
	}
}

// The diagnostics answer: the log as its caller may send it — another
// account's lines left out, the caller's own name written ‹you› — and the
// filtering platform's inventory.
func TestDiagnosticsLeaveOtherAccountsOut(t *testing.T) {
	srv, _, _ := testServer(t)
	srv.p.logPath = filepath.Join(srv.p.dataDir, "helper.log")
	os.MkdirAll(srv.p.dataDir, 0o700) //nolint:errcheck
	ts := "2026/12/17 10:00:00.000000 "
	lines := []string{
		ts + "starting (protocol 8, version 3.1.0, installed in C:\\Program Files\\Vair)",
		ts + "client connected (" + alice.String() + ")",
		ts + "client connected (" + bob.String() + ")",
		ts + "persistent block up for " + bob.user + " (tunnel \"vair-1\")",
		ts + "persistent block taken down by " + alice.user,
		ts + "owner disconnected (" + bob.String() + "): tearing the tunnel down",
		ts + "no tunnel came back within 15s: kill-switch down",
	}
	os.WriteFile(srv.p.logPath, []byte(strings.Join(lines, "\r\n")+"\r\n"), 0o600) //nolint:errcheck

	r := connect(t, srv, alice).do(t, srv, &api.Request{Op: api.OpDiagnostics})
	if !r.OK || r.Diagnostics == nil {
		t.Fatalf("diagnostics: %+v", r)
	}
	d := r.Diagnostics
	all := strings.Join(d.Log, "\n")
	if d.LogLeftOut != 3 || len(d.Log) != 4 {
		t.Errorf("left out %d, kept %d:\n%s", d.LogLeftOut, len(d.Log), all)
	}
	if strings.Contains(all, "bob") || strings.Contains(all, `PC\`) {
		t.Errorf("an account is named:\n%s", all)
	}
	if !strings.Contains(all, "user=‹you› session=1") || !strings.Contains(all, "taken down by ‹you›") {
		t.Errorf("the caller's lines:\n%s", all)
	}
	if d.WFP == nil || len(d.WFP.Sublayers) != 1 {
		t.Errorf("inventory: %+v", d.WFP)
	}
}

// The removal of hidden adapters runs beside the service's work; a tunnel's
// own name — the one being started, then the running one — is never taken.
func TestHiddenAdapterRemovalLeavesTheTunnelsName(t *testing.T) {
	srv, eng, sys := testServer(t)
	srv.removeHiddenAdapters()
	sys.mu.Lock()
	g := sys.hiddenGuard
	sys.mu.Unlock()
	if g == nil || g.Lock != &srv.adapterMu || g.InUse == nil {
		t.Fatalf("guard %+v", g)
	}
	var whileStarting bool
	eng.during = func(iface string) { whileStarting = g.InUse(iface) }
	a := connect(t, srv, alice)
	if r := a.do(t, srv, &api.Request{Op: api.OpStartTUN, Config: tunConfig("vair-81")}); !r.OK {
		t.Fatalf("start: %s", r.Error)
	}
	if !whileStarting {
		t.Error("the name of the tunnel being started was free to remove")
	}
	if !g.InUse("VAIR-81") || g.InUse("vair-82") {
		t.Errorf("running: in use %v, another name %v", g.InUse("vair-81"), g.InUse("vair-82"))
	}
	a.do(t, srv, &api.Request{Op: api.OpStop})
	if g.InUse("vair-81") {
		t.Error("a stopped tunnel's name still counts as in use")
	}
}

// A folder others can change runs nothing as SYSTEM: the tunnel and the DPI
// bypass are refused with the reason, and the blocks still answer.
func TestAnUnsafeFolderRunsNoEngine(t *testing.T) {
	srv, eng, _ := testServer(t)
	srv.unsafeDir = unsafeInstallText(`C:\Vair: BUILTIN\Users may write`)
	a := connect(t, srv, alice)
	r := a.do(t, srv, &api.Request{Op: api.OpStartTUN, Config: tunConfig("vair-81")})
	if r.OK || !strings.Contains(r.Error, "other accounts") {
		t.Fatalf("start: ok %v, error %q", r.OK, r.Error)
	}
	if eng.running() {
		t.Error("the engine was started")
	}
	if r := a.do(t, srv, &api.Request{Op: api.OpDPIStart}); r.OK || !strings.Contains(r.Error, "other accounts") {
		t.Errorf("DPI start: ok %v, error %q", r.OK, r.Error)
	}
	if r := a.do(t, srv, &api.Request{Op: api.OpPing}); !r.OK {
		t.Errorf("ping: %s", r.Error)
	}
}

func TestAppPathOfTakesOnlyVairExe(t *testing.T) {
	for in, want := range map[string]string{
		`D:\Apps\Vair\Vair.exe`:  `D:\Apps\Vair\Vair.exe`,
		` C:\x\..\Vair\vair.EXE`: `C:\Vair\vair.EXE`,
		`Vair.exe`:               "",
		`D:\Apps\Vair\evil.exe`:  "",
		``:                       "",
	} {
		if got := appPathOf(in); got != want {
			t.Errorf("appPathOf(%q) = %q, want %q", in, got, want)
		}
	}
}

// "IPv6: Blocked" keeps IPv6 in with the kill-switch off too: a block of its own
// that stands exactly as long as the tunnel it names, is no kill-switch to show
// or release, and is not there for the other two choices.
func TestIPv6IsKeptInForAsLongAsTheTunnel(t *testing.T) {
	srv, eng, sys := testServer(t)
	a := connect(t, srv, alice)
	start := func(iface string, block bool) {
		t.Helper()
		r := a.do(t, srv, &api.Request{Op: api.OpStartTUN, Config: tunConfig(iface), BlockIPv6: block,
			ServerIPs: []string{"192.0.2.1", "2001:db8::1", "not an address"}})
		if !r.OK {
			t.Fatalf("start %s: %s", iface, r.Error)
		}
	}
	start("vair-21", true)
	b := sys.ipv6Blocks()
	if len(b) != 1 || b[0].Tunnel != 21 || !b[0].OnlyIPv6 || len(b[0].Servers) != 2 {
		t.Fatalf("with the tunnel up: %+v", b)
	}
	if sys.standing() != 0 || srv.hasBlock() {
		t.Error("it is taken for the kill-switch's block")
	}
	start("vair-22", true)
	if b := sys.ipv6Blocks(); len(b) != 1 || b[0].Tunnel != 22 {
		t.Errorf("after a switch: %+v", b)
	}
	if r := a.do(t, srv, &api.Request{Op: api.OpKillSwitch}); !r.OK || len(sys.ipv6Blocks()) != 1 {
		t.Errorf("the kill-switch turned off: %v, %+v", r.Error, sys.ipv6Blocks())
	}
	a.do(t, srv, &api.Request{Op: api.OpStop})
	if b := sys.ipv6Blocks(); len(b) != 0 {
		t.Errorf("after a stop: %+v", b)
	}
	start("vair-23", true)
	eng.die()
	if b := sys.ipv6Blocks(); len(b) != 0 {
		t.Errorf("after the engine's end: %+v", b)
	}
	start("vair-24", false)
	if b := sys.ipv6Blocks(); len(b) != 0 {
		t.Errorf("not asked for: %+v", b)
	}
	// One that cannot be put up is said, not fatal: the tunnel is as it was.
	sys.mu.Lock()
	sys.openErr = errors.New("refused")
	sys.mu.Unlock()
	start("vair-25", true)
}
