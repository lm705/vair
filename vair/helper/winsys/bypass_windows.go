package winsys

import (
	"fmt"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
)

// Two packet-interception tools on the same traffic break each other: both grab
// the same connection, each mangles what the other already changed, and the
// result is worse than either alone. So before the service starts its own
// winws2 it looks for another one already running — winws/winws2 from somewhere
// other than this installation, or GoodbyeDPI — and declines rather than
// stacking on top of it, naming what it found so the app can tell the user.
//
// This is a courtesy check, not a security boundary: it only has to catch the
// ordinary case of the user leaving another tool running, so it matches by
// executable name and skips a process it cannot open rather than guessing.

// bypassProcessNames are the executables of the tools that would collide with
// ours, lowercased. winws2 is ours too — one from this install directory is not
// a conflict, which FindConflictingBypass tells apart by path.
var bypassProcessNames = map[string]bool{
	"winws.exe":      true,
	"winws2.exe":     true,
	"goodbyedpi.exe": true,
}

// FindConflictingBypass returns the executable name of another DPI-bypass tool
// running from outside ownDir, or "" if none is found. ownDir is this
// installation's bin directory, whose own winws2 is not a conflict.
func FindConflictingBypass(ownDir string) (string, error) {
	snap, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return "", fmt.Errorf("process snapshot: %w", err)
	}
	defer windows.CloseHandle(snap) //nolint:errcheck

	own := strings.ToLower(strings.TrimRight(RealPath(ownDir), `\`))
	var e windows.ProcessEntry32
	e.Size = uint32(unsafe.Sizeof(e))
	for err = windows.Process32First(snap, &e); err == nil; err = windows.Process32Next(snap, &e) {
		name := strings.ToLower(windows.UTF16ToString(e.ExeFile[:]))
		if !bypassProcessNames[name] {
			continue
		}
		// A matching name under our own bin is our winws2, not a conflict. A
		// process we cannot open to check its path is left alone — as SYSTEM
		// that is rare, and a false alarm that blocked the user would be worse
		// than missing an exotic case.
		path, err := processPath(e.ProcessID)
		if err != nil {
			continue
		}
		if own != "" && strings.HasPrefix(strings.ToLower(RealPath(path)), own+`\`) {
			continue
		}
		return windows.UTF16ToString(e.ExeFile[:]), nil
	}
	return "", nil
}

// processPath is the full image path of a process id.
func processPath(pid uint32) (string, error) {
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		return "", err
	}
	defer windows.CloseHandle(h) //nolint:errcheck
	buf := make([]uint16, windows.MAX_LONG_PATH)
	size := uint32(len(buf))
	if err := windows.QueryFullProcessImageName(h, 0, &buf[0], &size); err != nil {
		return "", err
	}
	return windows.UTF16ToString(buf[:size]), nil
}
