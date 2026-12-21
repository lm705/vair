package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"

	"vair/helper/api"
	"vair/helper/winsys"
)

// paths is everything on disk the service uses. All of it is decided here,
// from where the service itself was installed — never from a request.
type paths struct {
	// installDir is Program Files\Vair: the directory this exe is in, which
	// only administrators can write (secureInstallDir). The engines run from
	// its bin\.
	installDir string
	exe        string // installDir\vair-helper.exe — this program
	engine     string // installDir\bin\sing-box.exe — the one program the service runs
	xray       string // installDir\bin\xray.exe — the app runs it; the blocks let it out
	winws2     string // installDir\bin\winws2.exe — the DPI engine the service runs
	// app is Vair.exe, the app; the blocks and rules name it. Wherever the
	// user installed it — the setup program says where (-app, kept in the
	// service's Parameters key) — and installDir\Vair.exe when it did not.
	app string

	// dataDir is %ProgramData%\Vair, readable and writable by SYSTEM and
	// administrators only (dataDirSDDL). What a client sends that becomes a
	// file — a configuration, a rule-set — lands here.
	dataDir    string
	ruleSetDir string
	configPath string
	logPath    string
	statePath  string
	// zapretDir is %ProgramData%\Vair\zapret: the DPI bundle store, under the
	// same SYSTEM/administrators-only protection as dataDir. The active bundle,
	// the previous one kept for a rollback, and a staging directory live here.
	zapretDir string
}

// dataDirSDDL protects dataDir: SYSTEM and administrators, inherited by
// everything inside, and nothing inherited from ProgramData, which ordinary
// users can write to.
const dataDirSDDL = "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)"

// installDirSDDL is what the setup program's -install-service and the app's
// -repair give installDir: Program Files' own rules, kept even where
// somebody loosened Program Files — administrators and SYSTEM change it,
// everyone else (and packaged apps) reads and runs it.
const installDirSDDL = "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;BU)(A;OICI;0x1200a9;;;AC)"

// parametersKey holds what the setup program told the service about the
// installation: where the app is. Under the service's own key, so only
// administrators can change it, and it goes when the service does.
const parametersKey = `SYSTEM\CurrentControlSet\Services\` + api.ServiceName + `\Parameters`

// appPathOf is a path the setup program may name as the app: an absolute
// path to a file called Vair.exe. Anything else is ignored.
func appPathOf(s string) string {
	s = strings.TrimSpace(s)
	if s == "" || !filepath.IsAbs(s) || !strings.EqualFold(filepath.Base(s), "Vair.exe") {
		return ""
	}
	return filepath.Clean(s)
}

// storedAppPath is the app's path from the Parameters key, "" when none.
func storedAppPath() string {
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, parametersKey, registry.QUERY_VALUE)
	if err != nil {
		return ""
	}
	defer k.Close()
	v, _, err := k.GetStringValue("AppPath")
	if err != nil {
		return ""
	}
	return appPathOf(v)
}

// storeAppPath records where the setup program put the app.
func storeAppPath(app string) error {
	k, _, err := registry.CreateKey(registry.LOCAL_MACHINE, parametersKey, registry.SET_VALUE)
	if err != nil {
		return err
	}
	defer k.Close()
	return k.SetStringValue("AppPath", app)
}

func servicePaths() (paths, error) {
	exe, err := os.Executable()
	if err != nil {
		return paths{}, err
	}
	if p, err := filepath.EvalSymlinks(exe); err == nil {
		exe = p
	}
	pd, err := windows.KnownFolderPath(windows.FOLDERID_ProgramData, 0)
	if err != nil {
		return paths{}, fmt.Errorf("find ProgramData: %w", err)
	}
	dir := filepath.Dir(exe)
	data := filepath.Join(pd, "Vair")
	app := storedAppPath()
	if app == "" {
		app = filepath.Join(dir, "Vair.exe")
	}
	return paths{
		installDir: dir,
		exe:        exe,
		engine:     filepath.Join(dir, "bin", "sing-box.exe"),
		xray:       filepath.Join(dir, "bin", "xray.exe"),
		winws2:     filepath.Join(dir, "bin", "winws2.exe"),
		app:        app,
		dataDir:    data,
		ruleSetDir: filepath.Join(data, "rulesets"),
		configPath: filepath.Join(data, "tun.json"),
		logPath:    filepath.Join(data, "helper.log"),
		statePath:  filepath.Join(data, "block.json"),
		zapretDir:  filepath.Join(data, "zapret"),
	}, nil
}

// binDir is the install directory's bin\, where the engines live — winws2's own
// directory, which FindConflictingBypass treats as this installation's.
func (p paths) binDir() string { return filepath.Join(p.installDir, "bin") }

// blockApps are the programs the blocks let out on their own: the engines, to
// reach the servers, and the app, for what it does itself (tests, updates
// through the tunnel). Only those that exist: WFP identifies a program by its
// file, and a filter for a missing one cannot be made.
func (p paths) blockApps() []string {
	var out []string
	for _, f := range []string{p.engine, p.xray, p.app} {
		if st, err := os.Stat(f); err == nil && !st.IsDir() {
			out = append(out, f)
		}
	}
	return out
}

// ensureDataDir makes dataDir and sets its protection — every start, not only
// at install: a directory somebody recreated with ProgramData's inherited
// permissions would hand every user a file the service later reads. It is
// given to the administrators too: anyone can make a folder in ProgramData,
// and whoever made Vair's first would, as its owner, be able to change its
// permissions back.
func (p paths) ensureDataDir() error {
	if err := os.MkdirAll(p.ruleSetDir, 0o700); err != nil {
		return err
	}
	return winsys.ProtectDir(p.dataDir, dataDirSDDL)
}

// engineFiles are the files in installDir the service runs or loads as
// SYSTEM, besides itself.
func (p paths) engineFiles() []string {
	bin := p.binDir()
	return []string{p.engine, p.winws2, p.xray,
		filepath.Join(bin, "cygwin1.dll"), filepath.Join(bin, "WinDivert.dll"), filepath.Join(bin, "WinDivert64.sys")}
}

// insecureInstallDir says why someone other than the administrators could
// change what the service runs — this program, the engines, their folders, or
// a folder above that lets installDir be swapped for another — or "".
func (p paths) insecureInstallDir() string {
	for _, f := range append([]string{p.installDir, p.binDir(), p.exe}, p.engineFiles()...) {
		if why := winsys.ChangeableByOthers(f); why != "" {
			return why
		}
	}
	return ""
}

// secureInstallDir gives installDir Program Files' rules and then checks it:
// an error when someone other than the administrators could still change what
// the service runs. The setup program and the app's repair run this; the
// service only checks (insecureInstallDir).
func (p paths) secureInstallDir() error {
	if err := winsys.ProtectDir(p.installDir, installDirSDDL); err != nil {
		return fmt.Errorf("protect %s: %w", p.installDir, err)
	}
	if why := p.insecureInstallDir(); why != "" {
		return errors.New(unsafeInstallText(why))
	}
	return nil
}

// unsafeInstallText is what the service says about a folder others can
// change, at install and to every start it refuses.
func unsafeInstallText(why string) string {
	return "the Vair service's folder can be changed by other accounts (" + why +
		"), so it does not run programs from it as SYSTEM; reinstall Vair (the setup puts the service in Program Files)"
}
