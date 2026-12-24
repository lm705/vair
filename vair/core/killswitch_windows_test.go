package core

import (
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"vair/helper/wfp"

	"vair/internal/osutil"

	"vair/internal/killswitch"
)

// fakeWFP stands in for the machine: tests of the blocks must not reach for its real
// filters, nor for its firewall. "vair-N" is the tunnel with LUID N, and every
// step is an event.
type fakeWFP struct {
	installed []wfp.BlockOptions
	removes   int
	present   bool
	events    []string
	// shut: Windows Firewall refuses outbound traffic, as before 2.7.0.
	shut bool
}

func stubWFP(t *testing.T) *fakeWFP {
	t.Helper()
	f := &fakeWFP{}
	old := osutil.SetAppRootForTest(t.TempDir())
	restore := killswitch.ChangeMachineForTest(func(m *killswitch.Machine) {
		m.Install = func(o wfp.BlockOptions) error {
			f.installed, f.present = append(f.installed, o), true
			f.events = append(f.events, "install")
			return nil
		}
		m.Remove = func() error {
			f.removes++
			f.present = false
			f.events = append(f.events, "remove")
			return nil
		}
		m.Present = func() (bool, bool) { return f.present, true }
		m.LUID = func(iface string) (uint64, error) {
			return strconv.ParseUint(strings.TrimPrefix(iface, "vair-"), 10, 64)
		}
		m.Available = func() bool { return true }
		m.SetOutbound = func(profile, action string) error {
			f.events = append(f.events, "firewall:"+profile+"="+action)
			return nil
		}
		m.SetAllOutbound = func(string) error { return nil }
		m.RemoveRules = func() {}
		m.RulesPresent = func() bool { return false }
		m.FirewallBlocking = func() (bool, bool) { return f.shut, true }
		m.Elevate = func() { t.Error("a prompt for administrator rights") }
	})
	t.Cleanup(func() { killswitch.SetStrayForTest(false) }) // a release that was refused leaves its mark
	t.Cleanup(func() { restore(); osutil.SetAppRootForTest(old) })
	return f
}

// A block the user asked for is not stale, whatever ended the run before.
//
// Releasing it at startup was the old behaviour and it undid the setting: close
// the program with the switch on, open it again, and the machine had spent the
// gap — and now the moments after the start — on the open network with its real
// address. It comes down when the user says so, not because a program started.
func TestABlockTheUserAskedForIsNotLiftedByAStart(t *testing.T) {
	f := stubWFP(t)
	f.shut = true
	releases := func() int { return strings.Count(strings.Join(f.events, " "), "firewall:") }
	settingsMu.Lock()
	prev := appSettings
	appSettings.KillSwitch, appSettings.DNSLeakProtection = true, true
	settingsMu.Unlock()
	defer func() {
		settingsMu.Lock()
		appSettings = prev
		settingsMu.Unlock()
	}()

	writeMarker := func() {
		// The record a release before 2.7.0 left.
		if err := os.WriteFile(filepath.Join(osutil.DataDir(), "killswitch.json"),
			[]byte(`{"previous":{"Public":"Allow"},"iface":"vair-1"}`), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	// The switch is still on: the block stays, and so does the marker that says
	// how to undo it.
	settingsMu.Lock()
	appSettings.KillSwitchPersistent = true
	settingsMu.Unlock()
	writeMarker()
	keepBlockAtStart()
	if !killswitch.Held() {
		t.Error("a start lifted a block the user still wants")
	}
	if n := releases(); n != 0 {
		t.Errorf("the firewall was put back %d times", n)
	}

	// The same on the way out: an exit does not undo it either. This is the
	// case the user hit — close the program with the switch on, and the machine
	// was back on the open network with its real address.
	releaseBlockOnExit()
	if !killswitch.Held() {
		t.Error("closing the program lifted a block the user asked to outlive it")
	}
	if n := releases(); n != 0 {
		t.Errorf("the firewall was put back %d times on the way out", n)
	}

	// The switch has been turned off since: now it is stale, and a machine
	// nobody asked to block must not stay blocked.
	settingsMu.Lock()
	appSettings.KillSwitchPersistent = false
	settingsMu.Unlock()
	keepBlockAtStart()
	if killswitch.Held() {
		t.Error("a block nobody wants any more survived the start")
	}
	if releases() == 0 {
		t.Error("the firewall was never put back")
	}
}

// One set of filters, two settings behind it. Each session keeps the block only
// if something wants it for that session, and turning one switch off does not
// lift the block the other one still wants.
func TestTheBlockAnswersToTheSettingThatWantsIt(t *testing.T) {
	f := stubWFP(t)
	settingsMu.Lock()
	prev := appSettings
	settingsMu.Unlock()
	state.conn.mu.Lock()
	prevConn := state.conn.state
	state.conn.mu.Unlock()
	defer func() {
		settingsMu.Lock()
		appSettings = prev
		settingsMu.Unlock()
		state.conn.mu.Lock()
		state.conn.state = prevConn
		state.conn.mu.Unlock()
	}()
	set := func(persistent, proxyKS bool) AppSettings {
		settingsMu.Lock()
		appSettings.KillSwitch, appSettings.DNSLeakProtection = true, true
		appSettings.KillSwitchPersistent, appSettings.ProxyKillSwitch = persistent, proxyKS
		s := appSettings
		settingsMu.Unlock()
		return s
	}
	live := func(mode ConnMode) {
		state.conn.mu.Lock()
		state.conn.state = ConnState{Status: ConnConnected, Mode: mode}
		state.conn.mu.Unlock()
	}

	// The persistent set standing in a proxy session that has only the proxy
	// kill-switch on — an older build put it up for that switch — is not what
	// the session asks for: its block is the session's own now, and this one
	// would outlive a crash.
	set(false, true)
	if err := killswitch.Engage("", killswitch.Policy{}); err != nil {
		t.Fatal(err)
	}
	dropBlockNobodyWants(ModeProxy)
	if killswitch.Held() || f.present {
		t.Fatal("a persistent set the proxy kill-switch no longer asks for was kept")
	}

	// TUN with the persistent block; the proxy kill-switch is turned off in
	// the middle of it. Not this block's switch.
	before := set(true, true)
	live(ModeTUN)
	if err := killswitch.Engage("vair-5", killswitch.Policy{}); err != nil {
		t.Fatal(err)
	}
	AfterBlockSettingsChange(before, set(true, false))
	if !killswitch.Held() {
		t.Fatal("turning the proxy kill-switch off lifted the persistent block of a TUN session")
	}
	// Its own switch, off: down now.
	before = set(true, false)
	AfterBlockSettingsChange(before, set(false, false))
	if killswitch.Held() {
		t.Fatal("the persistent block stayed up after its switch was turned off")
	}

	// A proxy session with both on; the persistent switch goes off — the proxy
	// kill-switch still wants a block, now the session's own: it goes up before
	// the persistent set comes down.
	defer killswitch.ChangeMachineForTest(func(m *killswitch.Machine) {
		m.Open = func(wfp.BlockOptions) (func(), error) {
			f.events = append(f.events, "session up")
			return func() {}, nil
		}
	})()
	defer killswitch.ReleaseSession()
	before = set(true, true)
	live(ModeProxy)
	if err := killswitch.Engage("", killswitch.Policy{}); err != nil {
		t.Fatal(err)
	}
	f.events = nil
	AfterBlockSettingsChange(before, set(false, true))
	if !killswitch.SessionHeld() {
		t.Fatal("the proxy session lost its kill-switch when the other switch was turned off")
	}
	if killswitch.Held() {
		t.Fatal("the persistent set stayed after its switch was turned off")
	}
	if ev := strings.Join(f.events, ","); !strings.HasPrefix(ev, "session up,") || !strings.Contains(ev, "remove") {
		t.Fatalf("not the session block first and then the persistent set down: %s", ev)
	}
}

// A switch that is on is not a block that stands. Forcing a release nothing
// needed asked Windows for administrator rights whenever Vair ran without
// them — a prompt on every disconnect — and while Windows is ending the
// session no prompt may be raised at all.
func TestAReleaseAsksForRightsOnlyForABlockThatStands(t *testing.T) {
	stubWFP(t)
	elevations := 0
	defer killswitch.ChangeMachineForTest(func(m *killswitch.Machine) { m.Elevate = func() { elevations++ } })()
	rights := func(yes bool) {
		killswitch.ChangeMachineForTest(func(m *killswitch.Machine) { m.Available = func() bool { return yes } })
	}
	settingsMu.Lock()
	prev := appSettings
	appSettings.ProxyKillSwitch, appSettings.KillSwitchPersistent = true, false
	settingsMu.Unlock()
	defer func() {
		unattendedExit.Store(false)
		settingsMu.Lock()
		appSettings = prev
		settingsMu.Unlock()
	}()

	// Nothing standing, no rights: a disconnect must not raise a prompt.
	rights(false)
	releasePersistentKillSwitch()
	if elevations != 0 {
		t.Fatalf("%d elevation prompts for a block that was never there", elevations)
	}

	// A block put up by an elevated run, released by one without rights: the
	// filtering engine refuses the release, the record stays, and the prompt is
	// how the network comes back.
	rights(true)
	if err := killswitch.Engage("", killswitch.Policy{}); err != nil {
		t.Fatal(err)
	}
	rights(false)
	killswitch.ChangeMachineForTest(func(m *killswitch.Machine) { m.Remove = func() error { return errors.New("access denied") } })
	releasePersistentKillSwitch()
	if elevations != 1 {
		t.Fatalf("%d elevation prompts for a standing block, want 1", elevations)
	}

	// The same, while Windows is ending the session: no prompt; the next
	// start takes it down.
	unattendedExit.Store(true)
	releasePersistentKillSwitch()
	if elevations != 1 {
		t.Errorf("an elevation prompt was raised while the session was ending")
	}
}

// A kill-switch turned on in the middle of a session protects that session,
// not only the next one.
func TestAKillSwitchTurnedOnMidSessionTakesEffectNow(t *testing.T) {
	f := stubWFP(t)
	opened := 0
	defer killswitch.ChangeMachineForTest(func(m *killswitch.Machine) {
		m.Open = func(wfp.BlockOptions) (func(), error) { opened++; return func() {}, nil }
	})()
	settingsMu.Lock()
	prev := appSettings
	settingsMu.Unlock()
	state.conn.mu.Lock()
	prevConn := state.conn.state
	state.conn.mu.Unlock()
	defer func() {
		killswitch.ReleaseSession()
		settingsMu.Lock()
		appSettings = prev
		settingsMu.Unlock()
		state.conn.mu.Lock()
		state.conn.state = prevConn
		state.conn.mu.Unlock()
	}()
	live := func(mode ConnMode, iface string) {
		state.conn.mu.Lock()
		state.conn.state = ConnState{Status: ConnConnected, Mode: mode, TUNIface: iface}
		state.conn.mu.Unlock()
	}
	set := func(ks, persistent, proxyKS bool) AppSettings {
		settingsMu.Lock()
		appSettings.DNSLeakProtection = true
		appSettings.KillSwitch, appSettings.KillSwitchPersistent, appSettings.ProxyKillSwitch = ks, persistent, proxyKS
		s := appSettings
		settingsMu.Unlock()
		return s
	}

	live(ModeTUN, "vair-7")
	before := set(false, false, false)
	applyKillSwitchesToLiveSession(before, set(true, true, false))
	if opened != 1 || !killswitch.SessionHeld() {
		t.Error("the TUN kill-switch turned on mid-session did not block anything until a reconnect")
	}
	if len(f.installed) != 1 || f.installed[0].Tunnel != 7 {
		t.Errorf("the persistent block turned on mid-session was not put up for the tunnel: %+v", f.installed)
	}

	before = set(true, true, false)
	applyKillSwitchesToLiveSession(before, set(false, false, false))
	if killswitch.SessionHeld() {
		t.Error("the TUN kill-switch turned off mid-session kept blocking")
	}

	killswitch.Release()
	live(ModeProxy, "")
	before = set(false, false, false)
	o := opened
	applyKillSwitchesToLiveSession(before, set(false, false, true))
	if opened != o+1 || !killswitch.SessionHeld() {
		t.Error("the proxy kill-switch turned on mid-session was not put up")
	}
	if len(f.installed) != 1 {
		t.Errorf("the proxy kill-switch put the persistent set up: %+v", f.installed)
	}
}
