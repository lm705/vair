package osutil

import (
	"os"
	"path/filepath"
	"strings"
)

// appRootDir is %LOCALAPPDATA%\vair, falling back to %APPDATA%\vair — the layout
// the 1.10 release used, so an upgrading user's data is found in place.
//
// The old third fallback was "." and it is gone deliberately: returning a
// relative path meant the config DB, tabs and settings landed in the process's
// working directory. For a tray app started at login that is a directory the
// user never chose and will not think to look in, and two launches from
// different places would silently see two different databases.
func appRootDir() string {
	if d := envDir("LOCALAPPDATA"); d != "" {
		return filepath.Join(d, appDirName)
	}
	if d := envDir("APPDATA"); d != "" {
		return filepath.Join(d, appDirName)
	}
	return homeFallbackDir()
}

// volatileRootDir — Windows has no tmpfs equivalent of $XDG_RUNTIME_DIR, and
// %TEMP% is already per-user with a restrictive ACL, so the runtime/ subfolder
// of the app's own tree is both private enough and easier to reason about. This
// keeps generated engine configs inside one directory tree we fully control.
func volatileRootDir() string { return filepath.Join(AppDir(), "runtime") }

// NetworkPath reports whether reading path may go to another computer:
// \\server\share in any spelling, and the \\?\ and \\.\ forms, which can name
// one too. A drive letter is the user's own, a network one included.
func NetworkPath(path string) bool {
	path = strings.TrimSpace(path)
	return len(path) >= 2 && os.IsPathSeparator(path[0]) && os.IsPathSeparator(path[1])
}
