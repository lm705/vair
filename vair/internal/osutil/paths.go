package osutil

import (
	"os"
	"path/filepath"
)

// appDirName is "vair" — the same %LOCALAPPDATA% folder the 1.10 release used, so
// upgrading users keep all their data (DB, tabs, settings) with no export/import:
// 2.0 opens 1.10's configs.db / tabs.json / settings.json in place (same formats;
// the store applies its own migrations, and migrateDataLayout tidies the legacy
// flat layout into data\). NOTE: 2.0 replaces 1.10 — don't run both at once, or
// two writers hit the same DB.
const appDirName = "vair"

// appRootOverride redirects the whole tree, for tests only. The old TestMain
// trick — setting LOCALAPPDATA/APPDATA — only worked because every platform read
// those two variables; once Linux reads XDG_DATA_HOME instead, an env-based
// override silently stops protecting the developer's real profile on one of the
// two platforms. An explicit hook can't drift like that.
var appRootOverride string

// SetAppRootForTest points the data tree at dir and returns where it was
// pointed before. Test-only; see TestMain in core.
func SetAppRootForTest(dir string) (before string) {
	before, appRootOverride = appRootOverride, dir
	return before
}

// AppDir is the root of Vair's data — %LOCALAPPDATA%\vair on Windows,
// $XDG_DATA_HOME/vair on Linux (see appRootDir in paths_{windows,linux}.go).
// It does NOT create the directory; callers that write do their own MkdirAll.
func AppDir() string {
	if appRootOverride != "" {
		return appRootOverride
	}
	return appRootDir()
}

// DataDir is the durable data subfolder (db, tabs, settings).
//
// 0700, not 0755: this directory holds the config database, the web-interface
// token and the proxy passwords. On a shared Linux box a world-readable data
// dir hands every local account the token that controls this client over the
// network. Windows ignores the mode and relies on the profile's ACL, which
// already says the same thing.
func DataDir() string {
	d := filepath.Join(AppDir(), "data")
	_ = os.MkdirAll(d, 0o700)
	_ = os.Chmod(d, 0o700) // an existing directory from an older version
	return d
}

// RuntimeDir is transient engine state, regenerated each run.
func RuntimeDir() string {
	d := filepath.Join(AppDir(), "runtime")
	_ = os.MkdirAll(d, 0o700)
	_ = os.Chmod(d, 0o700) // engine configs live here; same reasoning as data/
	return d
}

// VolatileDir is for files that must not outlive the session and may hold
// secrets — generated engine configs carry proxy credentials, Reality keys and
// the server address. On Linux that's $XDG_RUNTIME_DIR/vair: tmpfs, mode 0700,
// per-user, wiped at logout. The previous home for those files was os.CreateTemp
// with an empty dir, i.e. /tmp — a shared directory whose names are guessable by
// glob and whose contents survive a logout.
//
// Created 0700 (not 0755 like the two above) because that is the whole point.
func VolatileDir() string {
	d := volatileRootDir()
	_ = os.MkdirAll(d, 0o700)
	return d
}

// DataPath returns a durable data file's path, preferring data/ but falling back
// to the legacy flat location if a file hasn't been migrated yet.
func DataPath(name string) string {
	np := filepath.Join(DataDir(), name)
	if _, err := os.Stat(np); err == nil {
		return np
	}
	if old := filepath.Join(AppDir(), name); FileExists(old) {
		return old
	}
	return np
}

// RuntimePath returns a transient runtime file's path under runtime/.
func RuntimePath(name string) string { return filepath.Join(RuntimeDir(), name) }

// envDir is the folder an environment variable names, or "". A relative one does
// not count — the XDG specification says so in as many words, and the data would
// be somewhere else at every start.
func envDir(name string) string {
	if d := os.Getenv(name); filepath.IsAbs(d) {
		return d
	}
	return ""
}

// homeFallbackDir is the last resort shared by both platforms: an absolute,
// per-user, predictable location. Anything is better than the "." this used to
// return — a relative path puts the config DB in whatever directory the process
// happened to be started from, which for a tray app launched at login is not a
// place the user will ever find.
func homeFallbackDir() string {
	if h, err := os.UserHomeDir(); err == nil && filepath.IsAbs(h) {
		return filepath.Join(h, "."+appDirName)
	}
	return filepath.Join(os.TempDir(), appDirName)
}

func FileExists(p string) bool { _, err := os.Stat(p); return err == nil }
