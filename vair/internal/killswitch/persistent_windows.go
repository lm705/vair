package killswitch

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"time"

	"vair/helper/wfp"
	"vair/helper/winsys"

	"vair/internal/osutil"

	"vair/internal/tunclient"
)

// The kill-switch that outlives the tunnel.
//
// sing-box's own strict_route already drops anything trying to leave outside
// the tunnel — but that filter belongs to the engine process, so it goes when
// the engine goes. A crash, a kill, or this program being closed all end the
// protection at the moment it is most wanted: the tunnel is gone and traffic
// resumes on the physical adapter, unprotected and unannounced.
//
// This holds the line in the Windows Filtering Platform instead — see
// helper/wfp for why not Windows Firewall, and for what is let through. The filters are persistent: they stay after this
// program exits and after a reboot, which is the point, and they come down
// when the user says so — a disconnect, the setting turned off, the red button
// on the connection bar, or, without the program's window,
// `Vair.exe --release-block` or the release-block.ps1 script written next to
// the marker.
//
// Builds before 2.7.0 did this with Windows Firewall's default outbound action
// and a group of allow rules. A block of that kind can still be standing when
// this build starts, so the code that takes it down is kept — see
// releaseLegacyBlockLocked — and nothing else of it.

// record is the marker written to disk while the block is engaged.
type record struct {
	// Engine is "wfp" for a block put up by this build. Empty means Windows
	// Firewall, from before 2.7.0.
	Engine string `json:"engine,omitempty"`
	// Previous is, for a Windows Firewall block, the DefaultOutboundAction each
	// profile had before, so its release restores what was there.
	Previous map[string]string `json:"previous,omitempty"`
	Iface    string            `json:"iface"`
	Since    time.Time         `json:"since"`
	PID      int               `json:"pid"`
	Gen      int               `json:"gen,omitempty"`
}

// legacy says the marker describes a Windows Firewall block.
func (st record) legacy() bool { return st.Engine == "" }

// Available says whether the blocks can be put up and taken down.
func Available() bool { return machine.Available() }

var mu sync.Mutex

// recordPath is where the state lives. In the data directory rather than
// a temp dir: a reboot must not wipe the one file that says how to undo this.
func recordPath() string { return filepath.Join(osutil.DataDir(), "killswitch.json") }

// Held reports whether a block is currently engaged (by us, or by a
// previous run of this program that did not get to release it).
func Held() bool {
	_, err := os.Stat(recordPath())
	return err == nil
}

// readRecord reads the marker, and says whether there was one.
func readRecord() (record, bool) {
	var st record
	data, err := os.ReadFile(recordPath())
	if err != nil {
		return st, false
	}
	_ = json.Unmarshal(data, &st)
	return st, true
}

// Engage blocks everything that is not the tunnel.
//
// iface is the TUN interface's name, whose traffic is let through; "" for the
// proxy kill-switch. Called again for every new tunnel while a block stands —
// the name is different each time on Windows — and then it replaces the whole
// set in one transaction, so a switch between configurations has no moment
// without a block and no moment with the new tunnel shut out.
func Engage(iface string, p Policy) error {
	mu.Lock()
	defer mu.Unlock()
	if !machine.Available() {
		return fmt.Errorf("the persistent kill-switch needs the same privileges as TUN mode")
	}
	opts, err := blockOptions(iface, p)
	if err != nil {
		return err
	}
	prev, had := readRecord()
	if err := machine.Install(opts); err != nil {
		return fmt.Errorf("the block could not be put in place: %w", err)
	}
	// A Windows Firewall block from an earlier build comes down only now that
	// this one is standing: never a moment with neither.
	if had && prev.legacy() {
		releaseLegacyBlockLocked(prev)
	}
	st := record{Engine: "wfp", Iface: iface, Since: time.Now(), PID: os.Getpid()}
	if had && !prev.legacy() && !prev.Since.IsZero() {
		st.Since = prev.Since
	}
	// Durable: this file is how the block gets taken down again. Written in
	// place and cut short by a crash or a restart, it would leave a standing
	// block beside a record nobody can read.
	data, err := json.MarshalIndent(st, "", "  ")
	if err == nil {
		err = osutil.WriteFileDurable(recordPath(), data, 0o600)
	}
	if err != nil {
		// The block stands all the same, and the window has to say so.
		stray.Store(true)
		Logf("warning", "kill-switch: the record of the block could not be written (%v)", err)
	}
	writeReleaseScript()
	switch {
	case had && !prev.legacy() && prev.Iface != iface:
		Logf("info", "kill-switch: block re-pointed at %s (traffic stayed blocked through the switch)", iface)
	case !had || prev.legacy():
		Logf("warning", "kill-switch: traffic outside the tunnel is blocked, and stays blocked if Vair stops. Release: disconnect, or run  %s", ReleaseHint())
	}
	return nil
}

// HeldForTunnel says which kind of session the standing block was put up for: a
// tunnel's when its record names one, a proxy session's when it names none.
func HeldForTunnel() (tunnel, known bool) {
	st, had := readRecord()
	if !had || st.legacy() {
		return false, false
	}
	return st.Iface != "", true
}

// ReleaseHint is the way out that works without the program's window: the
// program itself with --release-block, or the script beside the marker when
// the program is gone.
func ReleaseHint() string {
	exe, _ := os.Executable()
	if tunclient.Installed() {
		// The service takes it down for whoever asks; the script stays the
		// way out for when the program is gone, and that one does need rights.
		return fmt.Sprintf("\"%s\" --release-block  (or, as administrator, powershell -ExecutionPolicy Bypass -File \"%s\")", exe, releaseScriptPath())
	}
	return fmt.Sprintf("\"%s\" --release-block  as administrator (or powershell -ExecutionPolicy Bypass -File \"%s\")", exe, releaseScriptPath())
}

// Release takes the block down. Safe to call when nothing is
// engaged, and safe to call from a different run of the program than the one
// that engaged it — which is exactly the case it exists for.
//
// The marker is removed only when the block is really gone: a release that was
// refused must leave the machine describable, with the chip still on the bar.
func Release() {
	mu.Lock()
	defer mu.Unlock()
	st, had := readRecord()
	present, known := machine.Present()
	if !had && !(known && present) {
		return // nothing of ours to take down
	}
	if err := machine.Remove(); err != nil {
		Logf("error", "kill-switch: the block could not be taken down (%v) — it is still standing; run  %s", err, ReleaseHint())
		return
	}
	if had && st.legacy() && !releaseLegacyBlockLocked(st) {
		return
	}
	_ = os.Remove(recordPath())
	removeReleaseScript()
	if !legacyStray.Load() {
		stray.Store(false)
	}
	Logf("info", "kill-switch: block released")
}

// releaseLegacyBlockLocked takes down a Windows Firewall block of the kind
// builds before 2.7.0 put up: the default outbound action back to what the
// marker recorded, the allow-rule group removed. Reports whether it managed.
func releaseLegacyBlockLocked(st record) bool {
	machine.RemoveRules()
	// Restore per profile, falling back to Allow for anything the marker does
	// not name: a machine with no way out is a worse failure than a firewall
	// that is one setting more permissive than it was.
	// Every profile, or none of it counts. "At least one worked" was the old
	// test and it let a machine out of here with one profile still blocking.
	restored := len(st.Previous) > 0
	for profile, action := range st.Previous {
		if action == "" {
			action = "Allow"
		}
		if !winsys.IsProfileName(profile) {
			continue // junk from an older marker: not a profile, not restorable
		}
		if err := machine.SetOutbound(profile, action); err != nil {
			Logf("warning", "kill-switch: the %s profile would not go back to %q (%v)", profile, action, err)
			restored = false
		}
	}
	if !restored {
		if err := machine.SetAllOutbound("Allow"); err != nil {
			Logf("error", "kill-switch: the firewall could not be put back (%v) — the block is still standing; run  %s", err, ReleaseHint())
			return false
		}
	}
	return true
}

// ReleaseStale is called once at startup: a marker still on disk means
// the last run ended without releasing — a crash, a kill, or a machine switched
// off mid-session. Releasing it here is what keeps "no internet until Vair runs
// again" from becoming "no internet, and no idea why".
func ReleaseStale() {
	if !Held() {
		return
	}
	Logf("warning", "kill-switch: a block left over from the previous run — releasing it")
	Release()
}

// ForceRelease is the button of last resort: put this machine back on its
// network, whatever the marker says.
//
// Without administrator rights nothing below can run, and the person pressing
// the button is exactly the person who cannot afford to be told to go and find
// a terminal: their machine has no network. So Windows is asked for the rights
// instead — one prompt, for one run of this program with --release-block — and
// the program itself stays unelevated. It happens whenever we are not elevated,
// not only on failure: trying first would spend seconds on calls certain to be
// refused, and put "access is denied" in the log ahead of the prompt.
func ForceRelease() {
	if !machine.Available() {
		if Unattended() {
			// Windows is ending the session: a prompt now would hold the
			// shutdown up with nobody there to answer it. The next start takes
			// the block down — it is not the persistent one, or this would not
			// be running.
			Logf("warning", "kill-switch: the block needs administrator rights to come down and Windows is ending the session — the next start of Vair releases it")
			return
		}
		machine.Elevate()
		return
	}
	Release()
	standing, known := standsNow()
	if known && !standing {
		// Nothing is blocking, so nothing may go on claiming otherwise: a flag
		// left set here put "traffic blocked" on the bar over a machine that
		// was plainly online.
		stray.Store(false)
		legacyStray.Store(false)
		return
	}
	// Still standing after a proper release — the marker was missing or wrong —
	// or there is no telling, which is not the same as gone.
	if standing {
		Logf("warning", "kill-switch: the block is still standing after the release — taking it down directly")
	}
	if err := openEverythingOfOurs(); err != nil {
		Logf("error", "kill-switch: the block would not come down (%v) — run  %s", err, ReleaseHint())
		return
	}
	_ = os.Remove(recordPath())
	removeReleaseScript()
	stray.Store(false)
	legacyStray.Store(false)
	Logf("info", "kill-switch: block released")
}

// openEverythingOfOurs takes down every block this program could have put up,
// with or without a record of it: all our WFP filters, and — where there is
// evidence it was ours — a Windows Firewall block from an earlier build.
func openEverythingOfOurs() error {
	mu.Lock()
	defer mu.Unlock()
	if err := machine.Remove(); err != nil {
		return err
	}
	if legacyEvidence() {
		machine.RemoveRules()
		if err := machine.SetAllOutbound("Allow"); err != nil {
			return err
		}
	}
	return nil
}

// AnyInPlace reports whether any block of ours is in place: a marker, or
// our filters with or without one.
func AnyInPlace() bool {
	if Held() {
		return true
	}
	standing, _ := standsNow()
	return standing
}

// legacyStray remembers that the block found at start was a Windows Firewall
// one with no marker: the only case where opening the firewall's default
// action is ours to do without a record saying so.
var legacyStray atomic.Bool

// legacyEvidence says whether a Windows Firewall block standing now is ours:
// a marker from an earlier build, our allow-rule group still in the
// firewall, or the stray block found at start.
func legacyEvidence() bool {
	if st, had := readRecord(); had && st.legacy() {
		return true
	}
	if legacyStray.Load() {
		return true
	}
	// Not while Windows is ending the session: this is a PowerShell launch,
	// and the seconds it takes are the ones the rest of the teardown needs.
	if Unattended() {
		return false
	}
	return machine.RulesPresent()
}

// blockStandsNow says whether a block of ours is in force right now, and
// whether that could be told at all. Our WFP filters are asked directly; a
// Windows Firewall block counts only with evidence that it is ours.
func standsNow() (standing, known bool) {
	present, known := machine.Present()
	if known && present {
		return true, true
	}
	if legacyEvidence() {
		return machine.FirewallBlocking()
	}
	return false, known
}

// FindStray looks for a block standing without a marker to describe
// it, and remembers what it finds so the interface can offer to lift it.
//
// Our WFP filters answer the question of whose block it is by themselves: they
// carry our provider and our keys, so if they are there, they are ours. For a
// Windows Firewall block from an earlier build the evidence is weaker, and the
// old rule stands: "keep blocking after the tunnel is gone" is on, nothing
// else here asked for a block, and the firewall is shut.
//
// wanted is that setting.
func FindStray(wanted bool) {
	if Held() {
		return
	}
	if present, known := machine.Present(); known && present {
		mu.Lock()
		held := Held() // a connection has put it up meanwhile
		if !held {
			stray.Store(true)
		}
		mu.Unlock()
		if held {
			return
		}
		Logf("warning", "kill-switch: traffic is blocked from an earlier run and there is no record of it — release it from the connection bar, or connect")
		Changed()
		return
	}
	if !wanted {
		return
	}
	if blocking, _ := machine.FirewallBlocking(); !blocking {
		return
	}
	legacyStray.Store(true)
	stray.Store(true)
	Logf("warning", "kill-switch: traffic is blocked at the firewall from an earlier run and there is no record of what to put back — release it from the connection bar, or connect")
	Changed()
}

// FiltersPresent reports whether our block's filters are in the filtering
// engine — answered only where it can be asked; without the rights to ask,
// "no" is the answer, and the marker is what the caller goes by.
func FiltersPresent() bool {
	present, known := machine.Present()
	return known && present
}

// releaseBlockElevated takes the block down through a single UAC prompt: this
// program again, elevated, with --release-block, which does the release and
// exits. The alternative, relaunching the whole program as administrator, is
// heavier than what the button says and restarts the window.
//
// The marker is removed only if the block is actually gone afterwards. A prompt
// that was dismissed, or a release that failed inside the elevated process,
// must leave the machine describable: the chip has to stay on the bar.
func releaseBlockElevated() {
	Logf("info", "kill-switch: asking Windows for permission to take the block down")
	if _, err := winsys.PSFor(elevatedOpenScript(), 10*time.Minute); err != nil {
		Logf("error", "kill-switch: the block was not taken down (%v) — allow the prompt, or run  %s", err, ReleaseHint())
		return
	}
	if standing, known := standsNow(); standing || !known && Held() {
		// !known here is an unelevated process unable to read the filters. The
		// elevated run removes the marker when it succeeds, so the marker is
		// the answer: still there means still standing.
		if standing || Held() {
			Logf("error", "kill-switch: the block is still standing after the elevated attempt — run  %s", ReleaseHint())
			return
		}
	}
	_ = os.Remove(recordPath())
	stray.Store(false)
	legacyStray.Store(false)
	Logf("info", "kill-switch: block released")
}

// elevatedOpenScript is what that prompt runs. Separate from running it so its
// shape can be tested without a UAC dialog.
func elevatedOpenScript() string {
	exe, _ := os.Executable()
	// Start-Process is what raises the prompt; -Wait is what lets us check the
	// result afterwards rather than reporting success at the moment we asked.
	return "$ErrorActionPreference = 'Stop'; " +
		"Start-Process -FilePath '" + winsys.PSQuote(exe) + "' -ArgumentList '--release-block' -Verb RunAs -WindowStyle Hidden -Wait"
}

// ReleaseFromCommandLine is `Vair.exe --release-block`: take down every
// block of ours and report. Run elevated — by the red button through a UAC
// prompt, by the uninstaller, or by hand. Returns the process exit code.
func ReleaseFromCommandLine() int {
	if !machine.Available() {
		fmt.Fprintln(os.Stderr, "Vair --release-block: needs to run as administrator")
		return 2
	}
	Release()
	// "Cannot tell" is not "gone": the uninstaller goes by this exit code, and a
	// block left behind by it has no program to lift it.
	if standing, known := standsNow(); standing || !known {
		if err := openEverythingOfOurs(); err != nil {
			fmt.Fprintln(os.Stderr, "Vair --release-block:", err)
			return 1
		}
	}
	if standing, _ := standsNow(); standing {
		fmt.Fprintln(os.Stderr, "Vair --release-block: the block is still standing")
		return 1
	}
	_ = os.Remove(recordPath())
	removeReleaseScript()
	return 0
}

// Reconcile reconciles the marker with what is actually in force
// at a start, and tells the user when the machine has come up with no way out.
//
// The case that brings people here is a reboot for Windows updates with the
// block standing. The filters are persistent, so the machine comes back exactly
// as protected as it was, which is the point of the setting and also the moment
// it is most surprising: no browser, no mail, no update service, and Vair
// possibly not even started.
//
// Two things are worth doing about it. Say so where the user is looking, which
// is the caller's: true means the machine is shut. And handle the opposite
// mismatch: a block that is NOT there any more — something removed it — while
// the marker goes on claiming it, the chip sitting on the bar over a working
// connection with a button that has nothing to do.
func Reconcile() bool {
	blocking, known := standsNow()
	if !known {
		return false // could not read it; claim nothing
	}
	if !blocking {
		mu.Lock()
		// Asked again where no other can change it: a connection may have put a
		// block up since, and the record is that one's now.
		if present, known := machine.Present(); !known || present || !Held() {
			mu.Unlock()
			return false
		}
		_ = os.Remove(recordPath())
		removeReleaseScript()
		stray.Store(false)
		mu.Unlock()
		Logf("warning", "kill-switch: the block is no longer in place — something else removed it. The record of it has been dropped")
		Changed()
		return false
	}
	return true
}

// ── the way out without the program ───────────────────────────────────────────

// releaseScriptPath is where release-block.ps1 lives: beside the marker, in the
// data folder, which outlives both an uninstall of the program and a deleted
// Vair.exe.
func releaseScriptPath() string { return filepath.Join(osutil.DataDir(), "release-block.ps1") }

// writeReleaseScript leaves a way out that needs nothing of this program.
//
// WFP has no command of its own to remove a filter — no netsh verb, no
// PowerShell cmdlet — so a block whose program has been deleted would have no
// undo, on a machine that cannot download it again because the block is
// standing. This script calls the filtering engine directly with the same keys
// the program uses, generated from the same constants, and takes everything of
// ours down in one transaction.
func writeReleaseScript() {
	_ = osutil.WriteFileDurable(releaseScriptPath(), []byte(releaseScriptText()), 0o644)
}

func removeReleaseScript() { _ = os.Remove(releaseScriptPath()) }

func releaseScriptText() string {
	return wfp.ReleaseScript(releaseScriptPath(), recordPath())
}
