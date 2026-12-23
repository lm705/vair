package core

import (
	"context"
	"net"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"vair/helper/api"

	"vair/internal/tunclient"
)

// fakeDPIHelper is the service's side of the DPI requests, with no engine
// behind it: what it was asked, and what it answers.
type fakeDPIHelper struct {
	mu       sync.Mutex
	manifest api.DPIManifest
	lists    map[string][]string
	running  bool
	conflict string
	starts   []*api.Request // every dpi_start, refused ones too
	stops    int
	bundles  int
	targets  []api.DPIVPNTarget // of the last dpi_start or dpi_vpn_targets
	conns    []net.Conn
	// refuse is asked about every request before it is carried out; an answer
	// other than "" is the error it gets. It may block, as an engine that takes
	// its time does.
	refuse func(*api.Request) string
}

// withDPIHelper gives a test a service of its own and a bypass that is off, and
// puts back what was there.
func withDPIHelper(t *testing.T) *fakeDPIHelper {
	t.Helper()
	f := &fakeDPIHelper{
		manifest: api.DPIManifest{
			Version:  "2026.12.01",
			Presets:  []api.DPIItem{{ID: "general", Game: true}, {ID: "second"}},
			Services: []api.DPIItem{{ID: "youtube", Default: true, Check: []string{"https://www.youtube.com/"}}},
			VPN: []api.DPIItem{{ID: "tls-1"}, {ID: "tls-2"},
				{ID: "quic-1", Kind: api.VPNProtoQUIC}, {ID: "wg-1", Kind: api.VPNProtoWireGuard}},
		},
		lists: map[string][]string{"youtube": {"youtube.com", "googlevideo.com"}},
	}
	oldDial := dpiDial
	dpiDial = f.dial
	dpi.Lock()
	h, run, note, warn, servers, starting := dpi.h, dpi.run, dpi.note, dpi.warn, dpi.servers, dpi.starting
	dpi.h, dpi.run, dpi.note, dpi.warn, dpi.servers, dpi.starting = nil, dpiRun{}, "", "", nil, nil
	dpi.Unlock()
	withEmptyVPNTargets(t)
	t.Cleanup(func() {
		dpiOp.Lock() // whatever a test left running is over
		closeDPIClient()
		dpiDial = oldDial
		dpi.Lock()
		dpi.h, dpi.run, dpi.note, dpi.warn, dpi.servers, dpi.starting = h, run, note, warn, servers, starting
		dpi.Unlock()
		dpiOp.Unlock()
		f.mu.Lock()
		defer f.mu.Unlock()
		for _, c := range f.conns {
			c.Close()
		}
	})
	return f
}

func (f *fakeDPIHelper) dial() (*tunclient.Client, error) {
	near, far := net.Pipe()
	f.mu.Lock()
	f.conns = append(f.conns, far)
	f.mu.Unlock()
	go f.serve(api.NewConn(far))
	return tunclient.New(near)
}

func (f *fakeDPIHelper) serve(c *api.Conn) {
	for {
		r, err := c.ReadRequest()
		if err != nil {
			return
		}
		resp := f.answer(r)
		resp.ID = r.ID
		if c.WriteResponse(resp) != nil {
			return
		}
	}
}

func (f *fakeDPIHelper) answer(r *api.Request) *api.Response {
	f.mu.Lock()
	refuse := f.refuse
	if r.Op == api.OpDPIStart {
		f.starts = append(f.starts, r)
	}
	f.mu.Unlock()
	if refuse != nil {
		if why := refuse(r); why != "" {
			return &api.Response{Error: why}
		}
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	resp := &api.Response{OK: true}
	switch r.Op {
	case api.OpHello:
		resp.Protocol, resp.Version = api.ProtocolVersion, "test"
	case api.OpDPIStart:
		f.running, f.targets = true, nil
		if r.VPN != nil {
			f.targets = r.VPN.Targets
		}
	case api.OpDPIStop:
		f.running = false
		f.stops++
	case api.OpPutDPIBundle:
		f.running = false
		f.bundles++
	case api.OpDPIVPNTargets:
		f.targets = r.VPN.Targets
	case api.OpDPIManifest:
		m := f.manifest
		resp.DPIManifest = &m
	case api.OpDPILists:
		resp.DPILists = f.lists
	}
	resp.DPI = &api.DPIState{Running: f.running, BundleVersion: f.manifest.Version, Conflict: f.conflict}
	return resp
}

// set changes the service's state.
func (f *fakeDPIHelper) set(change func()) {
	f.mu.Lock()
	defer f.mu.Unlock()
	change()
}

// has reports whether the engine knows an address as a VPN server.
func (f *fakeDPIHelper) has(ip string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.ContainsFunc(f.targets, func(t api.DPIVPNTarget) bool { return t.IP == ip })
}

// eventually waits for something that happens on another goroutine.
func eventually(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for end := time.Now().Add(5 * time.Second); time.Now().Before(end); time.Sleep(5 * time.Millisecond) {
		if ok() {
			return
		}
	}
	t.Fatalf("never happened: %s", what)
}

func dpiNoteNow() (note string, on bool) {
	dpi.Lock()
	defer dpi.Unlock()
	return dpi.note, dpi.run.on
}

// An engine that stopped by itself stops being routed for, and the window is
// told why.
func TestAnEngineThatStoppedByItselfIsNotShownAsRunning(t *testing.T) {
	f := withDPIHelper(t)
	withProxySettings(t, func(s *AppSettings) { s.DPIServices = []string{"youtube"} })
	if err := SetDPIEnabled(true); err != nil {
		t.Fatal(err)
	}
	if len(effectiveDPIDomains()) == 0 {
		t.Fatal("no sites routed with the bypass on")
	}
	f.set(func() { f.running, f.conflict = false, "GoodbyeDPI" })
	tunclient.DPIChanged(api.DPIState{Running: false})
	note, on := dpiNoteNow()
	if on || effectiveDPIDomains() != nil {
		t.Error("sites are still routed around the VPN for an engine that is gone")
	}
	if !strings.Contains(note, "GoodbyeDPI") {
		t.Errorf("the reason does not name the conflicting tool: %q", note)
	}
}

// The service's word that it has given up on an engine, arriving after another
// has been started, is about the one before.
func TestALateWordAboutTheLastEngineIsNotAboutThisOne(t *testing.T) {
	withDPIHelper(t)
	withProxySettings(t, func(s *AppSettings) { s.DPIServices = []string{"youtube"} })
	if err := SetDPIEnabled(true); err != nil {
		t.Fatal(err)
	}
	tunclient.DPIChanged(api.DPIState{Running: false})
	if note, on := dpiNoteNow(); !on || note != "" {
		t.Errorf("a running engine is shown as stopped: on %v, %q", on, note)
	}
}

// A state read between the stop and the start of a restart does not turn the
// bypass off.
func TestAStatusReadDuringARestartDoesNotTurnTheBypassOff(t *testing.T) {
	f := withDPIHelper(t)
	withProxySettings(t, func(s *AppSettings) { s.DPIServices = []string{"youtube"} })
	if err := SetDPIEnabled(true); err != nil {
		t.Fatal(err)
	}
	dpiOp.Lock()
	f.set(func() { f.running = false }) // new sets are going in
	DPIStatus()
	f.set(func() { f.running = true })
	dpiOp.Unlock()
	eventually(t, "the question was asked again", func() bool { return !dpiRecheckQueued.Load() })
	dpiOp.Lock() // after it
	dpiOp.Unlock()
	if note, on := dpiNoteNow(); !on || note != "" {
		t.Errorf("a restart turned the bypass off: on %v, %q", on, note)
	}
}

// A connection to the service that ends between the engine's start and the end
// of the operation takes the engine with it.
func TestALostConnectionDuringAStartIsNotARunningBypass(t *testing.T) {
	f := withDPIHelper(t)
	withProxySettings(t, func(s *AppSettings) { s.DPIServices = []string{"youtube"} })
	f.refuse = func(r *api.Request) string {
		if r.Op == api.OpDPILists { // the engine is up, and the service goes away
			f.mu.Lock()
			for _, c := range f.conns {
				c.Close()
			}
			f.mu.Unlock()
		}
		return ""
	}
	SetDPIEnabled(true) //nolint:errcheck — which of the two notices first is not what is tested
	eventually(t, "the bypass is off", func() bool { _, on := dpiNoteNow(); return !on })
}

// A server on its way to being dialled waits until the engine has it, not until
// the engine has been asked to take it.
func TestADialWaitsForTheEngineToHaveItsServer(t *testing.T) {
	f := withDPIHelper(t)
	withProxySettings(t, func(s *AppSettings) { s.DPISitesOff, s.DPIVPN, s.DPIVPNStrategy = true, true, "tls-1" })
	first := "vless://" + vlessUUID + "@203.0.113.7:443?security=reality&sni=example.com&pbk=AAAA&type=tcp#a"
	if n := mustNode(t, first); n != nil {
		ensureVPNTarget(n, time.Second)
	}
	if err := SetDPIEnabled(true); err != nil {
		t.Fatal(err)
	}
	// The next server needs a port the engine was not started with: a restart,
	// which takes a while.
	f.set(func() {
		f.refuse = func(r *api.Request) string {
			switch r.Op {
			case api.OpDPIVPNTargets:
				return "a new port"
			case api.OpDPIStart:
				time.Sleep(400 * time.Millisecond)
			}
			return ""
		}
	})
	ensureVPNTarget(mustNode(t, strings.Replace(first, "203.0.113.7:443", "203.0.113.8:8443", 1)), 5*time.Second)
	if !f.has("203.0.113.8") {
		t.Error("the handshake went out before the engine had the server")
	}

	// A restart that is refused is an answer too: the dial does not wait it out.
	f.set(func() {
		f.refuse = func(r *api.Request) string {
			if r.Op == api.OpDPIVPNTargets || r.Op == api.OpDPIStart {
				return "refused"
			}
			return ""
		}
	})
	start := time.Now()
	ensureVPNTarget(mustNode(t, strings.Replace(first, "203.0.113.7:443", "203.0.113.9:9443", 1)), 5*time.Second)
	if d := time.Since(start); d > 2*time.Second {
		t.Errorf("waited %v for an engine that had refused", d)
	}
}

// A connection made while the bypass comes up waits for it, and no longer than
// it takes.
func TestAConnectionWaitsForABypassThatIsComingUp(t *testing.T) {
	f := withDPIHelper(t)
	withProxySettings(t, func(s *AppSettings) { s.DPIServices, s.DPIStartWithApp = []string{"youtube"}, true })
	waitDPIStart(context.Background()) // nothing coming up: at once
	expectDPIAtLaunch()
	f.refuse = func(r *api.Request) string {
		if r.Op == api.OpDPIStart {
			time.Sleep(200 * time.Millisecond)
		}
		return ""
	}
	go maybeStartDPIAtLaunch()
	waitDPIStart(context.Background())
	if len(effectiveDPIDomains()) == 0 {
		t.Error("the wait ended before the bypass was up")
	}

	// The one that follows a connection given up does not wait at all.
	over := dpiComingUp()
	defer over()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	start := time.Now()
	waitDPIStart(ctx)
	if d := time.Since(start); d > time.Second {
		t.Errorf("a cancelled connection waited %v", d)
	}
}

// A connection the app has already replaced says nothing about the engine that
// runs now when it ends.
func TestTheEndOfAReplacedConnectionStopsNothing(t *testing.T) {
	f := withDPIHelper(t)
	withProxySettings(t, func(s *AppSettings) { s.DPIServices = []string{"youtube"} })
	if err := SetDPIEnabled(true); err != nil {
		t.Fatal(err)
	}
	old, err := f.dial()
	if err != nil {
		t.Fatal(err)
	}
	old.Close()
	dpiEngineLost(old, "gone")
	if note, on := dpiNoteNow(); !on || note != "" {
		t.Errorf("on %v, note %q", on, note)
	}
}
