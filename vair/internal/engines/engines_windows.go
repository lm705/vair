//go:build windows

package engines

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"golang.org/x/sys/windows"

	"vair/core"
	"vair/helper/winsys"
	"vair/internal/osutil"
	"vair/internal/tunclient"
)

// Engine discovery on Windows. Two layouts, one search order, and the same
// division of labour as Linux (see engines_linux.go):
//
//  1. <folder of the exe>\bin — what an installer laid down. Owned by whoever
//     installed it, and for a per-machine install that means the user running
//     Vair cannot rewrite it. Preferred whenever it exists.
//  2. <folder of the exe> — engines sitting beside the program: a zip anyone
//     unpacked, and the dev tree, where bin\ holds Vair.exe and both engines.
//     Neither for a portable build, which carries its own: what lies beside it
//     — in Downloads, as a rule — is some other program's xray.exe, and an
//     elevated Vair would run it as administrator.
//  3. %LOCALAPPDATA%\vair\bin — writable, and where the portable build unpacks
//     the copies it carries inside itself.
//
// The order is not about convenience. A privileged Windows service for TUN —
// the same shape the Linux helper already has — may only ever spawn a binary
// the user cannot replace, so the read-only copy has to win when both exist.
// Nothing here depends on that service yet, and when it arrives it must apply
// this list to its OWN install directory rather than trusting what the app
// resolved: (2) and (3) are both writable by whoever runs the program.
//
// Rule-sets never resolve to (1): the refresher rewrites them at runtime, and
// a package directory is the wrong place for a file that changes. They live in
// %LOCALAPPDATA%\vair\rulesets and are seeded from whatever shipped.

// installedBinDir is the shipped copy of the engines: the service's, or bin\
// beside the running exe, or the exe's own folder — the last two not for a build
// that carries engines. "" when none holds an engine. Symlinks are resolved
// first so a shortcut target does not send us to the wrong folder.
func installedBinDir(carried bool) string {
	// With the helper service: its own bin\ — the engines it runs and the
	// ones its blocks let out are those, so the app runs the same files. A
	// portable copy on a machine with an installed Vair uses them too.
	// Then Program Files\Vair, where the setup program puts them whatever
	// folder it put the program in — for a copy whose service is missing.
	for _, dir := range []string{tunclient.InstallDir(), tunclient.DefaultDir()} {
		if dir == "" {
			continue
		}
		bin := filepath.Join(dir, "bin")
		if fileExists(filepath.Join(bin, "sing-box.exe")) && fileExists(filepath.Join(bin, "xray.exe")) {
			return bin
		}
	}
	if carried {
		return ""
	}
	exe, err := os.Executable()
	if err != nil {
		return ""
	}
	if p, err := filepath.EvalSymlinks(exe); err == nil {
		exe = p
	}
	here := filepath.Dir(exe)
	for _, dir := range []string{filepath.Join(here, "bin"), here} {
		if fileExists(filepath.Join(dir, "sing-box.exe")) || fileExists(filepath.Join(dir, "xray.exe")) {
			return dir
		}
	}
	return ""
}

// elevatedBinSDDL protects the engines an elevated portable copy runs:
// SYSTEM and the administrators, nobody else.
const elevatedBinSDDL = "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)"

// elevatedBinDir is %ProgramData%\Vair\portable\bin: where a portable copy
// running as administrator unpacks the engines it then runs as administrator.
// Not the profile's bin\ — every program the user runs, without elevation,
// can change that, and would get the administrator's rights through it.
func elevatedBinDir() (string, error) {
	pd, err := windows.KnownFolderPath(windows.FOLDERID_ProgramData, 0)
	if err != nil {
		return "", err
	}
	top := filepath.Join(pd, "Vair")
	dir := filepath.Join(top, "portable", "bin")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", fmt.Errorf("create %s: %w", dir, err)
	}
	// Anyone may make a folder in ProgramData: whoever made Vair's first
	// is its owner until this hands it to the administrators.
	if err := winsys.ProtectDir(top, elevatedBinSDDL); err != nil {
		return "", err
	}
	if why := winsys.ChangeableByOthers(dir); why != "" {
		return "", fmt.Errorf("%s can be changed by other accounts: %s", dir, why)
	}
	return dir, nil
}

// elevated: this process runs with an administrator's rights.
func elevated() bool { return windows.GetCurrentProcessToken().IsElevated() }

// writableBinDir is %LOCALAPPDATA%\vair\bin — the portable build's own copy of
// the engines, and the fallback for a dev tree.
func writableBinDir() (string, error) {
	dir := filepath.Join(osutil.AppDir(), "bin")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return "", fmt.Errorf("create bin dir: %w", err)
	}
	return dir, nil
}

// ruleSetsDir is the writable home of the geo data, the .srs sets and the GFW
// list. Always under the user's profile, whichever layout the engines came from.
func ruleSetsDir() (string, error) {
	bin, err := writableBinDir()
	if err != nil {
		return "", err
	}
	dir := filepath.Join(filepath.Dir(bin), "rulesets")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return "", err
	}
	return dir, nil
}

// installed records which layout won, so Extract does not undo the choice by
// pointing core back at the writable copy it did not use.
var installed string

// RegisterPaths records the engine paths with core SYNCHRONOUSLY, before the
// (slow) extraction runs in the background. Without this, the frontend's first
// ConnService.AppInfo() call races the extraction goroutine and sees
// state.singboxBin == "" → the TUN pill shows "sing-box not found". The paths
// are valid the instant the directory exists; in the portable build the .exe
// files land a moment later (Extract), well before the user could click connect.
//
// carried says this build has the engines inside.
func RegisterPaths(carried bool) {
	dir := installedBinDir(carried)
	if dir != "" {
		installed = dir
	} else {
		d, err := writableBinDir()
		if elevated() {
			d, err = elevatedBinDir()
		}
		if err != nil {
			return
		}
		dir = d
	}
	useEngines(dir)

	if rs, err := ruleSetsDir(); err == nil {
		// The profile's bin\ is where 2.5 and earlier kept them: a set refreshed
		// last week moves across instead of reverting to the baseline.
		var old []string
		if d, err := writableBinDir(); err == nil {
			old = append(old, d)
		}
		seedRuleSets(rs, []string{installed}, old)
		sweepLegacyRuleSets(rs)
		core.SetRuleSetDir(rs)
	}
}

// useEngines tells core that the engines are in dir, by its real name: the rule
// that keeps them, a test's included, off the tunnel compares paths, and Windows
// reports a running program under the real one.
func useEngines(dir string) {
	dir = winsys.RealPath(dir)
	core.SetBinDir(dir)
	core.SetEngines(filepath.Join(dir, "xray.exe"), filepath.Join(dir, "sing-box.exe"))
}

// Extract writes the engines and rule-set baselines a portable build carries
// into the writable directories, then points core at them.
//
// The bytes arrive as an argument rather than being embedded here: //go:embed
// cannot reach outside its own directory and the data lives in bin/ at the
// repository root, so the directives stay beside the data while the logic lives
// in a package of its own. A packaged build passes nothing and this returns
// immediately.
func Extract(files []File) error {
	if len(files) == 0 {
		return nil
	}
	if installed != "" {
		// The engines are already on disk, in the copy we prefer. Unpacking a
		// second set into the profile would waste 100 MB and leave two versions
		// for a future bug report to disagree about.
		return nil
	}
	bin, err := writableBinDir()
	if elevated() {
		bin, err = elevatedBinDir()
	}
	if err != nil {
		return err
	}
	rs, err := ruleSetsDir()
	if err != nil {
		return err
	}
	sweepUnfinished(bin)
	// Every file is tried, whatever happened to the one before: an engine still
	// held by a process of the last run left the databases out as well, and xray
	// did not start without them. Written aside and put in place whole
	// (osutil.WriteFileDurable), so that a connection started meanwhile, or a
	// start cut off here, does not find half an engine.
	var failed []error
	for _, f := range files {
		dst := filepath.Join(destDirFor(f, bin, rs), f.Name)
		// A rule-set baseline is written only when MISSING, so a runtime refresh
		// is never clobbered by the copy that shipped with the release.
		if f.KeepExisting && fileExists(dst) || !f.KeepExisting && !needsExtract(dst, f.Data) {
			continue
		}
		if err := osutil.WriteFileDurable(dst, f.Data, os.FileMode(f.Perm)); err != nil {
			failed = append(failed, fmt.Errorf("%s: %w", f.Name, err))
		}
	}
	useEngines(bin)
	return errors.Join(failed...)
}

// destDirFor sorts one embedded file into the directory it belongs in: engines
// beside each other in bin, everything the engines READ in rulesets, where the
// refresher can rewrite it.
func destDirFor(f File, bin, rulesets string) string {
	if isRuleSetFile(f.Name) {
		return rulesets
	}
	return bin
}

// needsExtract reports whether dst is missing or differs from src.
func needsExtract(dst string, src []byte) bool {
	info, err := os.Stat(dst)
	if err != nil || info.Size() != int64(len(src)) {
		return true
	}
	// Every byte: a file of the same size and the same start, changed
	// further in, is not the engine this build carries.
	have, err := os.ReadFile(dst)
	return err != nil || !bytes.Equal(have, src)
}

// sweepLegacyRuleSets removes the geo data left in the profile's bin\ folder by
// 2.5 and earlier, once the same file is safely in rulesets\.
//
// seedRuleSets copies rather than moves — deliberately, because the source may
// be a read-only package directory — and the copy left every .srs, .dat and
// gfw.txt sitting in bin\ as well: forty-odd megabytes of files nothing reads
// any more, in a folder the user opens looking for the engines. A user found
// them and asked what they were, which is the right question to have to ask
// about a file the program stopped using two releases ago.
//
// Only the WRITABLE bin — the one under the user's profile. The installed
// directory beside the exe is the shipped copy: it may be read-only, it may be
// shared, and it is not ours to tidy.
func sweepLegacyRuleSets(rulesets string) {
	bin, err := writableBinDir()
	if err != nil || bin == "" || bin == rulesets {
		return
	}
	entries, err := os.ReadDir(bin)
	if err != nil {
		return
	}
	for _, e := range entries {
		name := e.Name()
		if e.IsDir() || !isRuleSetFile(name) {
			continue
		}
		// Never before the copy exists where it is read from now: a delete that
		// runs first turns a stale file into a missing one, and xray refuses to
		// start without geoip.dat.
		if !fileExists(filepath.Join(rulesets, name)) {
			continue
		}
		_ = os.Remove(filepath.Join(bin, name))
	}
}
