package winsys

import (
	"net"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

// Leftover TUN adapters.
//
// Windows keeps a wintun adapter registered after the engine that created it
// dies, so a crash leaves one behind — holding the default route — and the
// reconnect fails on a name clash. The interface name carries a timestamp,
// hence the wildcards; xc-tun-* is from the 1.10 releases.
//
// Both sweeps ask first, in-process, whether there is anything to sweep. They
// run at every start and after every disconnect, and almost always there is
// nothing: the engine removes its adapter when it exits normally. A PowerShell
// launch each time, from a service running as SYSTEM, is what behaviour
// monitors flag — so PowerShell is started only for an adapter that is there,
// and removes it exactly as before.

// reapPrefixes are the adapter names the teardown sweep takes; startPrefixes
// the ones the start sweep takes (see GhostSweep for why not xc-tun-*).
var (
	reapPrefixes  = []string{"vair-", "xc-tun-"}
	startPrefixes = []string{"vair-"}
)

// ReapScript is the sweep after a teardown, with the adapter of a live session
// left alone.
//
// The sweep matches every vair-* adapter, and it runs in the background so a
// disconnect does not wait for it — which used to mean this: switch from one
// configuration to another, the teardown starts a sweep, the connect right
// behind it creates vair-<now>, and the sweep (a PowerShell launch, 300-700ms
// later) removes the adapter that was just made. sing-box carried on running
// with no interface, the window still said connected, and every packet went out
// the physical one. Excluding the live name means even a sweep that overlaps a
// connect cannot touch the adapter that connect is using.
func ReapScript(except string) string {
	const base = `Get-NetAdapter -Name 'vair-*','xc-tun-*' -ErrorAction SilentlyContinue`
	tail := ` | Remove-NetAdapter -Confirm:$false`
	if except == "" {
		return base + tail
	}
	return base + ` | Where-Object { $_.Name -ne '` + PSQuote(except) + `' }` + tail
}

// Reap is the sweep after a teardown: ReapScript, run only when an adapter it
// would take is there (or that cannot be told).
func Reap(except string) {
	if present, known := adaptersPresent(reapPrefixes, except); known && !present {
		return
	}
	RunSweep(ReapScript(except))
}

// StartAdapterScript removes the adapters the start sweep takes.
const StartAdapterScript = `Get-NetAdapter -Name 'vair-*' -ErrorAction SilentlyContinue | Remove-NetAdapter -Confirm:$false`

// GhostSweep is the sweep at a start: an engine still running with nobody
// driving it, then the adapter it made — in that order, because the adapter
// cannot go while its owner is alive.
//
// Engines are matched by their full path, never by image name. Vair 1.10 may be
// running beside this program, and a sweep by name would reach into it and kill
// a working tunnel; the path is what tells the two apart. For the same reason
// the adapter pattern here is vair-* alone — at a start, the only thing that
// owns an xc-tun-* adapter is a copy of 1.10 that is running now.
func GhostSweep(engines []string) {
	StopEngines(engines)
	if present, known := adaptersPresent(startPrefixes, ""); known && !present {
		return
	}
	RunSweep(StartAdapterScript)
}

// RunSweep runs one of those scripts and waits for it. Plain commands, built
// from names we generate.
func RunSweep(script string) {
	cmd := exec.Command("powershell.exe", PSArgs(script)...)
	cmd.Env = PSEnv()
	Hide(cmd)
	cmd.Run() //nolint:errcheck
}

// adaptersPresent says whether an adapter whose name starts with one of
// prefixes, other than except, is on the machine. known is false when the
// adapters could not be listed; the sweep then runs as it always did.
func adaptersPresent(prefixes []string, except string) (present, known bool) {
	ifs, err := net.Interfaces()
	if err != nil {
		return false, false
	}
	names := make([]string, 0, len(ifs))
	for _, i := range ifs {
		names = append(names, i.Name)
	}
	return anyAdapterMatches(names, prefixes, except), true
}

// anyAdapterMatches is the test Get-NetAdapter -Name 'prefix*' applies, with
// the live adapter excluded the way the script excludes it: case-insensitively.
func anyAdapterMatches(names, prefixes []string, except string) bool {
	for _, n := range names {
		if except != "" && strings.EqualFold(n, except) {
			continue
		}
		ln := strings.ToLower(n)
		for _, p := range prefixes {
			if strings.HasPrefix(ln, strings.ToLower(p)) {
				return true
			}
		}
	}
	return false
}

// StopEngines ends every running process started from one of these paths, and
// waits (briefly) for each to be gone so its adapter can follow. A process
// that cannot be opened to read its path is left alone — the safe way to fail.
func StopEngines(paths []string) {
	var want []string
	for _, p := range paths {
		if p != "" {
			want = append(want, p)
		}
	}
	if len(want) == 0 {
		return
	}
	snap, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return
	}
	defer windows.CloseHandle(snap) //nolint:errcheck
	var stopped []windows.Handle
	var e windows.ProcessEntry32
	e.Size = uint32(unsafe.Sizeof(e))
	for err = windows.Process32First(snap, &e); err == nil; err = windows.Process32Next(snap, &e) {
		exe := windows.UTF16ToString(e.ExeFile[:])
		if !nameIsOneOf(exe, want) {
			continue
		}
		path, err := processPath(e.ProcessID)
		if err != nil || !isEngine(path, want) {
			continue
		}
		h, err := windows.OpenProcess(windows.PROCESS_TERMINATE|windows.SYNCHRONIZE, false, e.ProcessID)
		if err != nil {
			continue
		}
		if windows.TerminateProcess(h, 1) != nil {
			windows.CloseHandle(h) //nolint:errcheck
			continue
		}
		stopped = append(stopped, h)
	}
	deadline := time.Now().Add(5 * time.Second)
	for _, h := range stopped {
		left := time.Until(deadline)
		if left < 0 {
			left = 0
		}
		windows.WaitForSingleObject(h, uint32(left/time.Millisecond)) //nolint:errcheck
		windows.CloseHandle(h)                                        //nolint:errcheck
	}
}

// nameIsOneOf narrows the process list to the engines' image names, the way
// Get-Process -Name did; the path decides.
func nameIsOneOf(exe string, paths []string) bool {
	for _, p := range paths {
		if strings.EqualFold(exe, filepath.Base(p)) {
			return true
		}
	}
	return false
}

// isEngine is the test that decides: the process runs from one of these very
// files. Compared the way PowerShell's -eq compared it, without regard to case.
func isEngine(path string, paths []string) bool {
	if path == "" {
		return false
	}
	for _, p := range paths {
		if p != "" && strings.EqualFold(filepath.Clean(path), filepath.Clean(p)) {
			return true
		}
	}
	return false
}
