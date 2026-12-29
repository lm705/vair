package killswitch

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"vair/helper/wfp"
	"vair/helper/winsys"

	"vair/internal/osutil"
)

// fakeMachine stands in for the machine: tests of the blocks must not reach for its real
// filters, nor for its firewall. "vair-N" is the tunnel with LUID N, and every
// step is an event.
type fakeMachine struct {
	installed []wfp.BlockOptions
	removes   int
	present   bool
	events    []string
	// shut: Windows Firewall refuses outbound traffic, as before 2.7.0.
	shut bool
}

func newFakeMachine(t *testing.T) *fakeMachine {
	t.Helper()
	f := &fakeMachine{}
	old := osutil.SetAppRootForTest(t.TempDir())
	restore := ChangeMachineForTest(func(m *Machine) {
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
	t.Cleanup(func() { restore(); osutil.SetAppRootForTest(old) })
	return f
}

// The release has to work from a DIFFERENT run of the program than the one that
// engaged the block — that is the case it exists for — so everything it needs
// must be on disk and nothing in memory.
func TestStaleBlockIsReleasedFromItsMarker(t *testing.T) {
	f := newFakeMachine(t)

	if Held() {
		t.Fatal("a fresh data dir already claims a block")
	}
	st := record{Previous: map[string]string{"Domain": "Allow", "Private": "Allow", "Public": "Allow"}}
	data, _ := json.Marshal(st)
	if err := os.WriteFile(recordPath(), data, 0o600); err != nil {
		t.Fatal(err)
	}
	if !Held() {
		t.Fatal("the marker was written and not seen")
	}
	Release()
	if Held() {
		t.Error("the marker survived the release — the next run would think a block is still standing")
	}
	if got := strings.Join(f.events, " "); strings.Count(got, "firewall:") != 3 || strings.Contains(got, "=Block") {
		t.Errorf("%s, want all three profiles put back to what they were", got)
	}
}

// Switching between configurations is where the leak was: the old adapter goes,
// the routes come back, and the engine's own filter dies with it. The block must
// NOT come down for that — but it must start letting the new tunnel through,
// whose name is different every time on Windows. And a block left by an earlier
// build, in Windows Firewall, gives way to the new one only once the new one is
// standing.
func TestBlockFollowsTheTunnelAcrossASwitch(t *testing.T) {
	f := newFakeMachine(t)

	// A Windows Firewall block left by 2.6.0 for an earlier tunnel.
	old := record{Previous: map[string]string{"Public": "Allow"}, Iface: "vair-1111", Gen: 1}
	data, _ := json.Marshal(old)
	if err := os.WriteFile(recordPath(), data, 0o600); err != nil {
		t.Fatal(err)
	}

	if err := Engage("vair-1111", Policy{}); err != nil {
		t.Fatalf("engage: %v", err)
	}
	if got := strings.Join(f.events, ","); got != "install,firewall:Public=Allow" {
		t.Errorf("order %q: the old block must come down only after the new one is up", got)
	}
	first, _ := readRecord()
	if first.Engine != "wfp" || first.Iface != "vair-1111" {
		t.Errorf("marker %+v, want this build's block for the tunnel in use", first)
	}

	// The user switches to another configuration: same block, new tunnel.
	if err := Engage("vair-2222", Policy{}); err != nil {
		t.Fatalf("re-point: %v", err)
	}
	if !Held() {
		t.Fatal("the block came down for a switch — that is the gap it exists to cover")
	}
	if f.removes != 0 {
		t.Errorf("the block was taken down %d times mid-switch — the moment it exists for", f.removes)
	}
	if n := len(f.installed); n != 2 || f.installed[1].Tunnel != 2222 {
		t.Errorf("sets installed: %+v, want the second one letting the new tunnel through", f.installed)
	}
	back, _ := readRecord()
	if back.Iface != "vair-2222" || !back.Since.Equal(first.Since) {
		t.Errorf("marker %+v, want the new tunnel and the block's original start", back)
	}
	if _, err := os.Stat(releaseScriptPath()); err != nil {
		t.Errorf("no way out without the program was left beside the marker: %v", err)
	}

	// And the release takes it all down, marker and script with it.
	Release()
	if Held() || f.present {
		t.Error("the release left the block or its record behind")
	}
	if _, err := os.Stat(releaseScriptPath()); err == nil {
		t.Error("the release script outlived the block")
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
		winsys.PSQuote(exe),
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
	f := newFakeMachine(t)

	if err := Engage("vair-3333", Policy{}); err != nil {
		t.Fatal(err)
	}
	if code := ReleaseFromCommandLine(); code != 0 || Held() || f.present {
		t.Errorf("with a marker: code %d, held %v, filters %v — want everything gone", code, Held(), f.present)
	}

	f.present = true // filters standing, marker lost
	if code := ReleaseFromCommandLine(); code != 0 || f.present {
		t.Errorf("without a marker: code %d, filters %v — want them gone", code, f.present)
	}

	machine.Available = func() bool { return false }
	if code := ReleaseFromCommandLine(); code == 0 {
		t.Error("an unelevated run reported success")
	}
}

// With the service out of reach there is no telling whether the block stands,
// and the removal is refused: that is not a release. It used to clear the chip
// and report success to the uninstaller.
func TestAReleaseThatCannotBeConfirmedIsNotOne(t *testing.T) {
	newFakeMachine(t)
	if err := Engage("vair-1", Policy{}); err != nil {
		t.Fatal(err)
	}
	machine.Present = func() (bool, bool) { return false, false }
	machine.Remove = func() error { return errors.New("the service is stopped") }
	stray.Store(true)
	t.Cleanup(func() { stray.Store(false) })
	if code := ReleaseFromCommandLine(); code == 0 {
		t.Error("the command line reported success")
	}
	ForceRelease()
	if !Held() || !stray.Load() {
		t.Errorf("record %v, chip %v: the window stopped saying that traffic is blocked", Held(), stray.Load())
	}
}

// A block whose record could not be written is still shown, and still comes down.
func TestABlockWithoutARecordIsStillShown(t *testing.T) {
	f := newFakeMachine(t)
	file := filepath.Join(t.TempDir(), "not-a-folder")
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	defer osutil.SetAppRootForTest(osutil.SetAppRootForTest(file))
	if err := Engage("vair-1", Policy{}); err != nil {
		t.Fatal(err)
	}
	if Held() || !Standing() {
		t.Errorf("record %v, standing %v", Held(), Standing())
	}
	Release()
	if Standing() || f.present {
		t.Errorf("after the release: standing %v, filters %v", Standing(), f.present)
	}
}

// The check at a start runs beside a connection that puts up a block of its own.
// It took that one's record for the old one and dropped it: the filters stood,
// and the program did not know of them.
func TestTheCheckAtAStartLeavesANewBlocksRecord(t *testing.T) {
	t.Cleanup(func() { stray.Store(false) })
	for _, there := range []bool{false, true} { // the filters, as the check first sees them
		for name, check := range map[string]func(){"Reconcile": func() { Reconcile() }, "FindStray": func() { FindStray(true) }} {
			f := newFakeMachine(t)
			stray.Store(false)
			asked := false
			machine.Present = func() (bool, bool) {
				if !asked {
					asked = true
					if err := Engage("vair-2", Policy{}); err != nil {
						t.Fatal(err)
					}
					return there, true
				}
				return f.present, true
			}
			check()
			if !Held() || stray.Load() {
				t.Errorf("%s, filters seen %v: record %v, called a stray %v", name, there, Held(), stray.Load())
			}
		}
	}

	// With no block at all the old record goes.
	f := newFakeMachine(t)
	if err := Engage("vair-1", Policy{}); err != nil {
		t.Fatal(err)
	}
	f.present = false
	if Reconcile() || Held() {
		t.Error("the record of a block that is gone was kept")
	}
}
