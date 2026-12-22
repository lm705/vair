package core

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"vair/internal/enginecfg"

	"vair/internal/leakcheck"
)

// vair.txt: what Vair holds at the moment the report is made. The log says
// what happened; this says where things stand — the connection and its error,
// the blocks that keep traffic in, the last leak check, and the engines on
// disk. A report made after a failure is made with the failure still on screen,
// and that state is gone by the next connect.

// reportEngineMaxFiles and reportEngineMaxBytes bound the checksum pass: an
// engine folder holds a handful of files, and a stray huge one is not worth
// reading in full while the user waits.
const (
	reportEngineMaxFiles = 40
	reportEngineMaxBytes = 256 << 20
)

// reportState is vair.txt.
func reportState() string {
	var b strings.Builder
	line := func(k, v string) {
		if v == "" {
			v = "—"
		}
		fmt.Fprintf(&b, "%-20s %s\n", k+":", v)
	}

	cs := state.conn.snap()
	b.WriteString("Connection\n")
	line("  status", string(cs.Status))
	if cs.Status != "" && cs.Status != "idle" {
		line("  mode", string(cs.Mode))
		line("  configuration", cs.EntryName)
		if len(cs.Chain) > 0 {
			line("  chain", strings.Join(cs.Chain, " → "))
		}
		line("  tunnel adapter", cs.TUNIface)
		line("  system proxy", yesNo(cs.SystemProxy))
		if !cs.StartedAt.IsZero() {
			line("  started", cs.StartedAt.Format("2006-01-02 15:04:05"))
		}
		if cs.NoAnswer {
			line("  server", "not answering")
		}
	}
	line("  error", cs.ErrMsg)

	b.WriteString("\nBlocks\n")
	settingsMu.RLock()
	tunKS, proxyKS := tunKillSwitchOf(appSettings), appSettings.ProxyKillSwitch
	settingsMu.RUnlock()
	// The setting, then the block a run left standing with no tunnel — the
	// tunnel's own block is in system.txt, with the filtering platform.
	on := map[bool]string{true: "on", false: "off"}
	line("  kill-switch", "TUN "+on[tunKS]+", proxy "+on[proxyKS])
	line("  held, no tunnel", yesNo(cs.Blocked))
	line("  persistent block", yesNo(PersistentKillSwitchHeld()))
	if r := BlockGapReason(); r != "" {
		line("  gap", r)
	}

	b.WriteString("\nLeak check (the last one)\n")
	lr := lastLeakResult()
	line("  verdict", lr.Verdict)
	// A "not run yet" carries the time it was reset at, a connect's start:
	// printed under "at" it read as the time of a check that never ran.
	if !lr.At.IsZero() && lr.Verdict != leakcheck.NotRun {
		line("  at", lr.At.Format("2006-01-02 15:04:05"))
	}
	line("  detail", lr.Detail)

	b.WriteString("\nEngines on disk\n")
	b.WriteString(reportEngines())
	return b.String()
}

// reportEngines lists the files of every folder the engines run from, with
// size, time and SHA-256 — against the release's checksums, that says whether
// an engine is the one Vair shipped, an old copy left by an earlier version,
// or a file something else put there.
func reportEngines() string {
	var dirs []string
	seen := map[string]bool{}
	for _, d := range reportOwnDirs() {
		k := strings.ToLower(filepath.Clean(d))
		if seen[k] {
			continue
		}
		seen[k] = true
		if fi, err := os.Stat(d); err != nil || !fi.IsDir() {
			continue // a folder this kind of copy does not have
		}
		dirs = append(dirs, d)
	}
	if len(dirs) == 0 {
		return "  (no engine is registered yet)\n"
	}
	var b strings.Builder
	for _, d := range dirs {
		fmt.Fprintf(&b, "  %s\n", d)
		ents, err := os.ReadDir(d)
		if err != nil {
			fmt.Fprintf(&b, "    (could not be read: %v)\n", err)
			continue
		}
		sort.Slice(ents, func(i, j int) bool { return ents[i].Name() < ents[j].Name() })
		n := 0
		for _, e := range ents {
			if e.IsDir() {
				continue
			}
			if n == reportEngineMaxFiles {
				b.WriteString("    … more files not listed\n")
				break
			}
			n++
			fi, err := e.Info()
			if err != nil {
				fmt.Fprintf(&b, "    %-28s (%v)\n", e.Name(), err)
				continue
			}
			fmt.Fprintf(&b, "    %-28s %10d  %s  %s\n", e.Name(), fi.Size(),
				fi.ModTime().Format("2006-01-02 15:04"), fileSHA256(filepath.Join(d, e.Name()), fi.Size()))
		}
		if n == 0 {
			b.WriteString("    (empty)\n")
		}
	}
	return b.String()
}

// fileSHA256 is a file's checksum in hex, or why there is none.
func fileSHA256(path string, size int64) string {
	if size > reportEngineMaxBytes {
		return "(too large to read)"
	}
	f, err := os.Open(path)
	if err != nil {
		return "(" + err.Error() + ")"
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "(" + err.Error() + ")"
	}
	return "sha256 " + hex.EncodeToString(h.Sum(nil))
}

func yesNo(v bool) string {
	if v {
		return "yes"
	}
	return "no"
}

// reportHostsLines reads a hosts file: how many entries it has, and the ones
// that name a host Vair itself uses (reportOwnHosts, the tunnel check's) —
// those are shown, the rest are counted only.
func reportHostsLines(data string) string {
	own := reportKeptHosts()
	if h, _ := enginecfg.CheckTarget(tunnelCheckURL()); h != "" {
		own[strings.ToLower(h)] = true
	}
	var b strings.Builder
	n := 0
	for _, ln := range strings.Split(data, "\n") {
		ln = strings.TrimSpace(ln)
		if i := strings.IndexByte(ln, '#'); i >= 0 {
			ln = strings.TrimSpace(ln[:i])
		}
		f := strings.Fields(ln)
		if len(f) < 2 {
			continue
		}
		n++
		for _, h := range f[1:] {
			if own[strings.ToLower(h)] && h != "localhost" {
				fmt.Fprintf(&b, "  names a host Vair uses: %s\n", strings.Join(f, " "))
				break
			}
		}
	}
	return fmt.Sprintf("  %d entries\n", n) + b.String()
}

func joinAddrs(as []netip.Addr) string {
	s := make([]string, len(as))
	for i, a := range as {
		s[i] = a.String()
	}
	return strings.Join(s, ", ")
}
