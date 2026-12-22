package core

import (
	"encoding/json"
	"errors"
	"os"
	"strconv"
	"strings"
	"testing"

	"vair/helper/wfp"

	"vair/internal/osutil"
)

// fakeWFP stands in for the filtering engine: tests of the marker handling must
// not reach for the machine's real filters.
type fakeWFP struct {
	installed []blockOptions
	removes   int
	present   bool
	events    *[]string
}

func stubWFP(t *testing.T) *fakeWFP {
	t.Helper()
	f := &fakeWFP{events: &[]string{}}
	oi, or, op, ob, pr := wfpInstallBlock, wfpRemoveBlock, wfpBlockPresent, ksBlockOptions, ksPrivileged
	wfpInstallBlock = func(o blockOptions) error {
		f.installed = append(f.installed, o)
		f.present = true
		*f.events = append(*f.events, "install")
		return nil
	}
	wfpRemoveBlock = func() error {
		f.removes++
		f.present = false
		*f.events = append(*f.events, "remove")
		return nil
	}
	wfpBlockPresent = func() (bool, bool) { return f.present, true }
	ksBlockOptions = func(iface string) (blockOptions, error) {
		luid, _ := strconv.ParseUint(strings.TrimPrefix(iface, "vair-"), 10, 64)
		return blockOptions{Tunnel: luid, Apps: []string{`C:\x\Vair.exe`}}, nil
	}
	ksPrivileged = func() bool { return true }
	t.Cleanup(func() {
		wfpInstallBlock, wfpRemoveBlock, wfpBlockPresent, ksBlockOptions, ksPrivileged = oi, or, op, ob, pr
	})
	return f
}

// The release has to work from a DIFFERENT run of the program than the one that
// engaged the block — that is the case it exists for — so everything it needs
// must be on disk and nothing in memory.
func TestStaleBlockIsReleasedFromItsMarker(t *testing.T) {
	stubWFP(t)
	dir := t.TempDir()
	oldRoot := osutil.SetAppRootForTest(dir)
	defer osutil.SetAppRootForTest(oldRoot)

	// The machine's own firewall stays out of this: what is under test is that a
	// marker left by a dead run is found, acted on, and cleared.
	var restored []string
	ksSetOutbound = func(profile, action string) error { restored = append(restored, profile+"="+action); return nil }
	ksSetAllOutbound = func(string) error { return nil }
	ksRemoveRules = func() {}
	defer func() {
		ksSetOutbound, ksSetAllOutbound, ksRemoveRules = setOutboundActionFor, setOutboundAction, removeKillSwitchRules
	}()
	if killSwitchHeld() {
		t.Fatal("a fresh data dir already claims a block")
	}
	st := killSwitchState{Previous: map[string]string{"Domain": "Allow", "Private": "Allow", "Public": "Allow"}}
	data, _ := json.Marshal(st)
	if err := os.WriteFile(killSwitchMarker(), data, 0o600); err != nil {
		t.Fatal(err)
	}
	if !killSwitchHeld() {
		t.Fatal("the marker was written and not seen")
	}
	releaseKillSwitch()
	if killSwitchHeld() {
		t.Error("the marker survived the release — the next run would think a block is still standing")
	}
	if len(restored) != 3 {
		t.Errorf("restored %v, want all three profiles put back to what they were", restored)
	}
}

// Switching between configurations is where the leak was: the old adapter goes,
// the routes come back, and the engine's own filter dies with it. The block must
// NOT come down for that — but it must start letting the new tunnel through,
// whose name is different every time on Windows. And a block left by an earlier
// build, in Windows Firewall, gives way to the new one only once the new one is
// standing.
func TestBlockFollowsTheTunnelAcrossASwitch(t *testing.T) {
	dir := t.TempDir()
	oldRoot := osutil.SetAppRootForTest(dir)
	defer osutil.SetAppRootForTest(oldRoot)
	f := stubWFP(t)
	ksSetOutbound = func(profile, action string) error {
		*f.events = append(*f.events, "legacy-restore")
		return nil
	}
	ksSetAllOutbound = func(string) error { return nil }
	ksRemoveRules = func() {}
	defer func() {
		ksSetOutbound, ksSetAllOutbound, ksRemoveRules = setOutboundActionFor, setOutboundAction, removeKillSwitchRules
	}()

	// A Windows Firewall block left by 2.6.0 for an earlier tunnel.
	old := killSwitchState{Previous: map[string]string{"Public": "Allow"}, Iface: "vair-1111", Gen: 1}
	data, _ := json.Marshal(old)
	if err := os.WriteFile(killSwitchMarker(), data, 0o600); err != nil {
		t.Fatal(err)
	}

	if err := engageKillSwitch("vair-1111"); err != nil {
		t.Fatalf("engage: %v", err)
	}
	if got := strings.Join(*f.events, ","); got != "install,legacy-restore" {
		t.Errorf("order %q: the old block must come down only after the new one is up", got)
	}
	first, _ := readKillSwitchState()
	if first.Engine != "wfp" || first.Iface != "vair-1111" {
		t.Errorf("marker %+v, want this build's block for the tunnel in use", first)
	}

	// The user switches to another configuration: same block, new tunnel.
	if err := engageKillSwitch("vair-2222"); err != nil {
		t.Fatalf("re-point: %v", err)
	}
	if !killSwitchHeld() {
		t.Fatal("the block came down for a switch — that is the gap it exists to cover")
	}
	if f.removes != 0 {
		t.Errorf("the block was taken down %d times mid-switch — the moment it exists for", f.removes)
	}
	if n := len(f.installed); n != 2 || f.installed[1].Tunnel != 2222 {
		t.Errorf("sets installed: %+v, want the second one letting the new tunnel through", f.installed)
	}
	back, _ := readKillSwitchState()
	if back.Iface != "vair-2222" || !back.Since.Equal(first.Since) {
		t.Errorf("marker %+v, want the new tunnel and the block's original start", back)
	}
	if _, err := os.Stat(releaseScriptPath()); err != nil {
		t.Errorf("no way out without the program was left beside the marker: %v", err)
	}

	// And the release takes it all down, marker and script with it.
	releaseKillSwitch()
	if killSwitchHeld() || f.present {
		t.Error("the release left the block or its record behind")
	}
	if _, err := os.Stat(releaseScriptPath()); err == nil {
		t.Error("the release script outlived the block")
	}
}

// A block the user asked for is not stale, whatever ended the run before.
//
// Releasing it at startup was the old behaviour and it undid the setting: close
// the program with the switch on, open it again, and the machine had spent the
// gap — and now the moments after the start — on the open network with its real
// address. It comes down when the user says so, not because a program started.
func TestABlockTheUserAskedForIsNotLiftedByAStart(t *testing.T) {
	stubWFP(t)
	dir := t.TempDir()
	oldRoot := osutil.SetAppRootForTest(dir)
	defer osutil.SetAppRootForTest(oldRoot)

	releases := 0
	ksSetOutbound = func(profile, action string) error { releases++; return nil }
	ksSetAllOutbound = func(string) error { return nil }
	ksRemoveRules = func() {}
	defer func() {
		ksSetOutbound, ksSetAllOutbound, ksRemoveRules = setOutboundActionFor, setOutboundAction, removeKillSwitchRules
	}()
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
		st := killSwitchState{Previous: map[string]string{"Public": "Allow"}, Iface: "vair-1"}
		data, _ := json.Marshal(st)
		if err := os.WriteFile(killSwitchMarker(), data, 0o600); err != nil {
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
	if !killSwitchHeld() {
		t.Error("a start lifted a block the user still wants")
	}
	if releases != 0 {
		t.Errorf("the firewall was put back %d times", releases)
	}

	// The same on the way out: an exit does not undo it either. This is the
	// case the user hit — close the program with the switch on, and the machine
	// was back on the open network with its real address.
	releaseBlockOnExit()
	if !killSwitchHeld() {
		t.Error("closing the program lifted a block the user asked to outlive it")
	}
	if releases != 0 {
		t.Errorf("the firewall was put back %d times on the way out", releases)
	}

	// The switch has been turned off since: now it is stale, and a machine
	// nobody asked to block must not stay blocked.
	settingsMu.Lock()
	appSettings.KillSwitchPersistent = false
	settingsMu.Unlock()
	keepBlockAtStart()
	if killSwitchHeld() {
		t.Error("a block nobody wants any more survived the start")
	}
	if releases == 0 {
		t.Error("the firewall was never put back")
	}
}

// What comes back from PowerShell is not always what PowerShell was asked for.
// A progress record — "Preparing modules for first use", rendered as CLIXML on
// the stream we read — was parsed as a firewall profile and written into the
// marker; the release then built a command around that name, the command
// failed, and a real profile was left blocking. A disconnect that leaves the
// firewall half shut is the worst kind of half: the machine looks online to
// whoever is on the other profile and is silent on this one.
func TestOnlyRealProfilesSurviveTheRead(t *testing.T) {
	for _, name := range []string{"Domain", "private", "PUBLIC"} {
		if !isFirewallProfileName(name) {
			t.Errorf("%q is a firewall profile and was refused", name)
		}
	}
	for _, junk := range []string{"", "<Objs Version", "Preparing modules for first use.", "Name"} {
		if isFirewallProfileName(junk) {
			t.Errorf("%q was taken for a firewall profile", junk)
		}
	}
	for _, action := range []string{"Allow", "block", "NotConfigured"} {
		if !isOutboundAction(action) {
			t.Errorf("%q is an outbound action and was refused", action)
		}
	}
	for _, junk := range []string{"", `"1.1.0.1" xmlns="http://schemas.microsoft.com/powershell/2004/04"`, "Completed"} {
		if isOutboundAction(junk) {
			t.Errorf("%q was taken for an outbound action", junk)
		}
	}
}

// Someone who closes the program with a block standing and opens it again
// WITHOUT administrator rights cannot run a single one of the commands that
// would put their network back — and they are the person who needs it most,
// since their machine has no network at all. The red button asks Windows for
// permission instead of failing.
func TestTheUnprivilegedReleaseAsksForPermission(t *testing.T) {
	script := elevatedOpenScript()
	exe, _ := os.Executable()
	for _, want := range []string{
		"Start-Process",
		"-Verb RunAs", // this is what raises the prompt
		"-Wait",       // and this is what lets the result be checked
		"--release-block",
		psQuote(exe),
	} {
		if !strings.Contains(script, want) {
			t.Errorf("the elevated release is missing %q:\n%s", want, script)
		}
	}
	if strings.Contains(script, "Set-NetFirewallProfile") {
		t.Error("the elevated release opens Windows Firewall wholesale — the program decides what is ours")
	}
}

// The way out that needs nothing of the program: every key the program can use,
// the sublayer and the provider, in one transaction, and "not found" is not an
// error — the script must work on a machine where half of it is already gone.
func TestReleaseScriptNamesEverythingOfOurs(t *testing.T) {
	script := releaseScriptText()
	for i := 0; i < wfp.MaxFilters; i++ {
		if !strings.Contains(script, wfp.FilterKey(i).String()) {
			t.Fatalf("filter key %d is missing from the script", i)
		}
	}
	for _, want := range []string{
		wfp.SublayerKey.String(), wfp.ProviderKey.String(),
		"FwpmTransactionBegin0", "FwpmTransactionCommit0", "FwpmTransactionAbort0",
		strconv.FormatUint(0x80320003, 10), // FWP_E_FILTER_NOT_FOUND
	} {
		if !strings.Contains(script, want) {
			t.Errorf("the release script is missing %q", want)
		}
	}
	for _, r := range script {
		if r > 127 {
			t.Fatalf("non-ASCII %q in the script — Windows PowerShell 5.1 reads a file without a BOM as the ANSI code page", r)
		}
	}
}

// `Vair.exe --release-block` takes down a block whose marker says it is there,
// and one whose marker was lost, and says so in its exit code.
func TestReleaseFromTheCommandLine(t *testing.T) {
	dir := t.TempDir()
	oldRoot := osutil.SetAppRootForTest(dir)
	defer osutil.SetAppRootForTest(oldRoot)
	f := stubWFP(t)

	if err := engageKillSwitch("vair-3333"); err != nil {
		t.Fatal(err)
	}
	if code := ReleaseBlockFromCommandLine(); code != 0 || killSwitchHeld() || f.present {
		t.Errorf("with a marker: code %d, held %v, filters %v — want everything gone", code, killSwitchHeld(), f.present)
	}

	f.present = true // filters standing, marker lost
	if code := ReleaseBlockFromCommandLine(); code != 0 || f.present {
		t.Errorf("without a marker: code %d, filters %v — want them gone", code, f.present)
	}

	ksPrivileged = func() bool { return false }
	if code := ReleaseBlockFromCommandLine(); code == 0 {
		t.Error("an unelevated run reported success")
	}
}

// "Not blocking" and "cannot tell" have to be different answers. The startup
// reconciliation throws away the only record of a standing block when the
// firewall says nothing is blocking — which is right after a Windows upgrade
// has reset it, and catastrophic if it were said because the firewall could
// not be read at all.
func TestTheFirewallReadSeparatesNoFromCannotTell(t *testing.T) {
	cases := []struct {
		name           string
		out            string
		blocking, know bool
	}{
		{"blocking", "ACTIVE:Public\nPROFILE:Domain=True/Allow\nPROFILE:Private=True/Allow\nPROFILE:Public=True/Block", true, true},
		{"open", "ACTIVE:Public\nPROFILE:Domain=True/Allow\nPROFILE:Private=True/Allow\nPROFILE:Public=True/NotConfigured", false, true},
		// Nothing readable: no profiles at all. The marker must survive this.
		{"unreadable", "", false, false},
	}
	for _, c := range cases {
		_, profiles := parseFirewallState(c.out)
		blocking, known := false, len(profiles) > 0
		for _, p := range profiles {
			if strings.EqualFold(p.Outbound, "Block") {
				blocking = true
			}
		}
		if blocking != c.blocking || known != c.know {
			t.Errorf("%s: blocking=%v known=%v, want %v/%v", c.name, blocking, known, c.blocking, c.know)
		}
	}
}

// One set of filters, two settings behind it. Each session keeps the block only
// if something wants it for that session, and turning one switch off does not
// lift the block the other one still wants.
func TestTheBlockAnswersToTheSettingThatWantsIt(t *testing.T) {
	dir := t.TempDir()
	oldRoot := osutil.SetAppRootForTest(dir)
	defer osutil.SetAppRootForTest(oldRoot)
	f := stubWFP(t)
	ksSetOutbound = func(string, string) error { return nil }
	ksSetAllOutbound = func(string) error { return nil }
	ksRemoveRules = func() {}
	settingsMu.Lock()
	prev := appSettings
	settingsMu.Unlock()
	state.conn.mu.Lock()
	prevConn := state.conn.state
	state.conn.mu.Unlock()
	defer func() {
		ksSetOutbound, ksSetAllOutbound, ksRemoveRules = setOutboundActionFor, setOutboundAction, removeKillSwitchRules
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
	if err := engageKillSwitch(""); err != nil {
		t.Fatal(err)
	}
	dropBlockNobodyWants(ModeProxy)
	if killSwitchHeld() || f.present {
		t.Fatal("a persistent set the proxy kill-switch no longer asks for was kept")
	}

	// TUN with the persistent block; the proxy kill-switch is turned off in
	// the middle of it. Not this block's switch.
	before := set(true, true)
	live(ModeTUN)
	if err := engageKillSwitch("vair-5"); err != nil {
		t.Fatal(err)
	}
	AfterBlockSettingsChange(before, set(true, false))
	if !killSwitchHeld() {
		t.Fatal("turning the proxy kill-switch off lifted the persistent block of a TUN session")
	}
	// Its own switch, off: down now.
	before = set(true, false)
	AfterBlockSettingsChange(before, set(false, false))
	if killSwitchHeld() {
		t.Fatal("the persistent block stayed up after its switch was turned off")
	}

	// A proxy session with both on; the persistent switch goes off — the proxy
	// kill-switch still wants a block, now the session's own: it goes up before
	// the persistent set comes down.
	oo := wfpOpenTunnelBlock
	wfpOpenTunnelBlock = func(blockOptions) (func(), error) {
		*f.events = append(*f.events, "session up")
		return func() {}, nil
	}
	defer func() {
		releaseTunnelBlock()
		wfpOpenTunnelBlock = oo
	}()
	before = set(true, true)
	live(ModeProxy)
	if err := engageKillSwitch(""); err != nil {
		t.Fatal(err)
	}
	*f.events = nil
	AfterBlockSettingsChange(before, set(false, true))
	if !tunnelBlockHeld() {
		t.Fatal("the proxy session lost its kill-switch when the other switch was turned off")
	}
	if killSwitchHeld() {
		t.Fatal("the persistent set stayed after its switch was turned off")
	}
	if ev := strings.Join(*f.events, ","); !strings.HasPrefix(ev, "session up,") || !strings.Contains(ev, "remove") {
		t.Fatalf("not the session block first and then the persistent set down: %s", ev)
	}
}

// A switch that is on is not a block that stands. Forcing a release nothing
// needed asked Windows for administrator rights whenever Vair ran without
// them — a prompt on every disconnect — and while Windows is ending the
// session no prompt may be raised at all.
func TestAReleaseAsksForRightsOnlyForABlockThatStands(t *testing.T) {
	dir := t.TempDir()
	oldRoot := osutil.SetAppRootForTest(dir)
	defer osutil.SetAppRootForTest(oldRoot)
	stubWFP(t)
	ksSetOutbound = func(string, string) error { return nil }
	ksSetAllOutbound = func(string) error { return nil }
	ksRemoveRules = func() {}
	elevations := 0
	oe := ksElevate
	ksElevate = func() { elevations++ }
	settingsMu.Lock()
	prev := appSettings
	appSettings.ProxyKillSwitch, appSettings.KillSwitchPersistent = true, false
	settingsMu.Unlock()
	defer func() {
		ksSetOutbound, ksSetAllOutbound, ksRemoveRules = setOutboundActionFor, setOutboundAction, removeKillSwitchRules
		ksElevate = oe
		unattendedExit.Store(false)
		settingsMu.Lock()
		appSettings = prev
		settingsMu.Unlock()
	}()

	// Nothing standing, no rights: a disconnect must not raise a prompt.
	ksPrivileged = func() bool { return false }
	releasePersistentKillSwitch()
	if elevations != 0 {
		t.Fatalf("%d elevation prompts for a block that was never there", elevations)
	}

	// A block put up by an elevated run, released by one without rights: the
	// filtering engine refuses the release, the record stays, and the prompt is
	// how the network comes back.
	ksPrivileged = func() bool { return true }
	if err := engageKillSwitch(""); err != nil {
		t.Fatal(err)
	}
	ksPrivileged = func() bool { return false }
	wfpRemoveBlock = func() error { return errors.New("access denied") }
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
	dir := t.TempDir()
	oldRoot := osutil.SetAppRootForTest(dir)
	defer osutil.SetAppRootForTest(oldRoot)
	f := stubWFP(t)
	opened := 0
	oo := wfpOpenTunnelBlock
	wfpOpenTunnelBlock = func(o blockOptions) (func(), error) { opened++; return func() {}, nil }
	settingsMu.Lock()
	prev := appSettings
	settingsMu.Unlock()
	state.conn.mu.Lock()
	prevConn := state.conn.state
	state.conn.mu.Unlock()
	defer func() {
		releaseTunnelBlock()
		wfpOpenTunnelBlock = oo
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
	if opened != 1 || !tunnelBlockHeld() {
		t.Error("the TUN kill-switch turned on mid-session did not block anything until a reconnect")
	}
	if len(f.installed) != 1 || f.installed[0].Tunnel != 7 {
		t.Errorf("the persistent block turned on mid-session was not put up for the tunnel: %+v", f.installed)
	}

	before = set(true, true, false)
	applyKillSwitchesToLiveSession(before, set(false, false, false))
	if tunnelBlockHeld() {
		t.Error("the TUN kill-switch turned off mid-session kept blocking")
	}

	releaseKillSwitch()
	live(ModeProxy, "")
	before = set(false, false, false)
	o := opened
	applyKillSwitchesToLiveSession(before, set(false, false, true))
	if opened != o+1 || !tunnelBlockHeld() {
		t.Error("the proxy kill-switch turned on mid-session was not put up")
	}
	if len(f.installed) != 1 {
		t.Errorf("the proxy kill-switch put the persistent set up: %+v", f.installed)
	}
}
