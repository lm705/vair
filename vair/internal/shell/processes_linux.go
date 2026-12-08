package shell

import (
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
)

// ListRunningProcessNames feeds the "apps without VPN" picker: the set of
// process names a user could plausibly want to exclude.
//
// /proc is the whole API. Each numeric directory is a PID, and the name listed
// is the file name of its executable — the /proc/<pid>/exe link. That is what
// sing-box matches the rule against: it finds a connection's socket through
// netlink, the process by walking /proc/<pid>/fd, and its path with
// os.Readlink("/proc/<pid>/exe") (common/process/searcher_linux.go). The list
// used to show /proc/<pid>/comm instead, which is not the same string: the
// kernel cuts it to 15 characters ("chrome_crashpad_handler" became
// "chrome_crashpad") and a program may rename itself in it (Firefox's tabs are
// "Isolated Web Co"), so a name picked from the list could match nothing.
//
// The link is readable for the user's own processes, which are the ones anyone
// wants on this list. Someone else's — a system daemon — falls back to comm.
//
// Kernel threads are skipped. They show up in /proc like everything else, they
// have no executable, and they would bury the applications the user is looking
// for under a hundred entries named kworker/3:1H. The test is an empty cmdline,
// which is what the kernel reports for them.
func ListRunningProcessNames() []string { return listProcessNames("/proc") }

// listProcessNames is ListRunningProcessNames over a /proc at the given root,
// for the tests.
func listProcessNames(proc string) []string {
	entries, err := os.ReadDir(proc)
	if err != nil {
		return nil
	}
	seen := make(map[string]struct{}, 128)
	for _, e := range entries {
		pid := e.Name()
		if _, err := strconv.Atoi(pid); err != nil {
			continue // /proc/self, /proc/meminfo, …
		}
		// A process that exits mid-scan makes every read here fail. That is
		// normal rather than exceptional, and it simply means the process does
		// not belong in the list.
		cmdline, err := os.ReadFile(filepath.Join(proc, pid, "cmdline"))
		if err != nil || len(cmdline) == 0 {
			continue // gone, or a kernel thread
		}
		if name := processName(filepath.Join(proc, pid)); name != "" {
			seen[name] = struct{}{}
		}
	}
	out := make([]string, 0, len(seen))
	for name := range seen {
		out = append(out, name)
	}
	// Case-insensitive: this is a list a human reads, and having "Discord" sort
	// far away from "code" helps nobody.
	sort.Slice(out, func(i, j int) bool {
		return strings.ToLower(out[i]) < strings.ToLower(out[j])
	})
	return out
}

// processName is the name the engine will see for the process in dir (a
// /proc/<pid>): the file name of its executable, or its comm when the link
// cannot be read. An executable replaced on disk while it runs reads as
// "<path> (deleted)"; the suffix is not part of the name.
func processName(dir string) string {
	if exe, err := os.Readlink(filepath.Join(dir, "exe")); err == nil {
		exe = strings.TrimSuffix(exe, " (deleted)")
		if base := filepath.Base(exe); base != "." && base != "/" && base != "" {
			return base
		}
	}
	comm, err := os.ReadFile(filepath.Join(dir, "comm"))
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(comm))
}
