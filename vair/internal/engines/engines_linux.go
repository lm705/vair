package engines

import (
	"os"
	"path/filepath"

	"vair/core"
	"vair/internal/osutil"
)

// Engine discovery on Linux differs from Windows in one important way: the
// binaries are expected to come from the PACKAGE, not to be extracted into the
// user's home.
//
// That is a security requirement, not a packaging preference. The privileged
// helper planned for TUN mode runs with ProtectHome=yes precisely so it cannot
// be asked to execute something under $HOME — a user-writable sing-box that the
// helper would run as root is a trivial escalation. So the package path wins,
// and the writable fallback exists only for development and for tarball
// installs where TUN is not available anyway.
var engineSearchDirs = []string{
	"/usr/lib/vair/bin", // .deb / .rpm — root-owned, what the helper may spawn
	"/usr/local/lib/vair/bin",
}

// ruleSetDirs are where the packages put the geo data.
var ruleSetDirs = []string{"/usr/lib/vair/rulesets", "/usr/local/lib/vair/rulesets"}

// engineDir is the writable fallback: the app's own data dir. Note it is NOT
// /tmp — that is frequently mounted noexec under systemd hardening, and is
// wiped between boots.
func engineDir() (string, error) {
	dir := filepath.Join(osutil.AppDir(), "bin")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return "", err
	}
	return dir, nil
}

// RegisterPaths points core at whichever engine copies exist, preferring
// the package location. Rule-sets always resolve to a writable directory of
// their own, because the refresher rewrites them and the package dir may be
// read-only — see core.SetRuleSetDir. The argument is Windows's: no build here
// carries engines inside.
func RegisterPaths(bool) {
	dirs := engineSearchDirs
	if d, err := engineDir(); err == nil {
		dirs = append(dirs, d)
	}
	for _, dir := range dirs {
		xray := filepath.Join(dir, "xray")
		singbox := filepath.Join(dir, "sing-box")
		if !fileExists(singbox) && !fileExists(xray) {
			continue
		}
		core.SetBinDir(dir)
		core.SetEngines(realPath(xray), realPath(singbox))
		break
	}
	if d, err := engineDir(); err == nil {
		rs := filepath.Join(filepath.Dir(d), "rulesets")
		// Beside the engines last, for layouts where everything sits together:
		// a tarball, a source tree.
		seedRuleSets(rs, ruleSetDirs, []string{d})
		core.SetRuleSetDir(rs)
	}
}

// realPath is the name the system gives a program running from path. The rule
// that keeps the engines, a test's included, off the tunnel compares by it.
func realPath(path string) string {
	if p, err := filepath.EvalSymlinks(path); err == nil {
		return p
	}
	return path
}

// Extract is a no-op here: nothing is embedded on Linux, because the packages
// install the engines under /usr/lib/vair/bin where the privileged helper is
// allowed to run them from. The argument is accepted and ignored so the two
// platforms present the same call to main.
func Extract([]File) error { return nil }
