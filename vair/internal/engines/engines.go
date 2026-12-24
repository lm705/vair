// Package engines owns where the proxy engines and their geo data live: finding
// them, and — on the platform that ships them inside the binary — writing them
// out.
//
// It deliberately does not embed anything. //go:embed cannot reference a path
// outside the directory of the file that declares it, and the data sits in bin/
// at the repository root; so the directives stay beside the data in package
// main, and the bytes are handed here as File values. That split is what lets
// this logic live somewhere other than the root package while the payload stays
// where the build system expects it.
package engines

import (
	"os"
	"path/filepath"
	"strings"

	"vair/core"
	"vair/internal/osutil"
)

// File is one thing to write into the engine directory.
type File struct {
	Name string
	Data []byte
	Perm uint32
	// KeepExisting marks a file that must never overwrite one already on disk.
	// The rule-set baselines are refreshed from upstream at runtime, and
	// re-writing the shipped copy at every launch would silently undo that.
	KeepExisting bool
}

// isRuleSetFile reports whether a name is something the engines READ rather than
// something they are. The two go to different directories on both platforms —
// one writable, one not — so the answer has to be the same on both.
func isRuleSetFile(name string) bool {
	return strings.HasSuffix(name, ".srs") || strings.HasSuffix(name, ".dat") || name == "gfw.txt"
}

// isReleaseData reports whether a rule-set file is as old as the program it came
// with: xray's own databases, which nothing refreshes. The others are
// downloaded again as they age (core/ruleset.go).
func isReleaseData(name string) bool { return name == "geoip.dat" || name == "geosite.dat" }

// seedRuleSets brings what the engines read into dst, the writable folder they
// read it from. shipped are the folders this release's files are in, the first
// that has a file deciding; old are where earlier versions kept theirs, and
// only fill what is missing.
//
// It has to happen before anything reads them: xray resolves geoip.dat and
// geosite.dat through XRAY_LOCATION_ASSET, which core points at dst, and
// refuses to start without them.
//
// A copy that is there stays: it may have been refreshed since. It gives way to
// a shipped one that is newer — an update of the program — and xray's databases
// to any other than the release's: they were written once, and every later
// version went on with the first one's.
func seedRuleSets(dst string, shipped, old []string) {
	if err := os.MkdirAll(dst, 0o755); err != nil {
		core.LogEvent("warning", "rule sets: %v", err)
		return
	}
	sweepUnfinished(dst)
	settled := map[string]bool{}
	for i, src := range append(append([]string(nil), shipped...), old...) {
		if src == "" || src == dst {
			continue
		}
		entries, err := os.ReadDir(src)
		if err != nil {
			continue
		}
		for _, e := range entries {
			name := e.Name()
			if e.IsDir() || !isRuleSetFile(name) || settled[name] {
				continue
			}
			from, err := os.Stat(filepath.Join(src, name))
			if err != nil {
				continue
			}
			fromRelease := i < len(shipped)
			settled[name] = fromRelease
			if have, err := os.Stat(filepath.Join(dst, name)); err == nil {
				newer := from.ModTime().After(have.ModTime()) || isReleaseData(name) && from.Size() != have.Size()
				if !fromRelease || !newer {
					continue
				}
			}
			if err := copyFile(filepath.Join(src, name), filepath.Join(dst, name), from); err != nil {
				core.LogEvent("warning", "rule sets: %s: %v", name, err)
			}
		}
	}
}

// copyFile puts a copy of from at to, with the time of the original: how old a
// list is decides when it is downloaded again.
func copyFile(from, to string, info os.FileInfo) error {
	data, err := os.ReadFile(from)
	if err != nil {
		return err
	}
	if err := osutil.WriteFileDurable(to, data, 0o644); err != nil {
		return err
	}
	return os.Chtimes(to, info.ModTime(), info.ModTime())
}

// sweepUnfinished removes what a write that was cut off left in dir
// (osutil.WriteFileDurable): an engine's is seventy megabytes.
func sweepUnfinished(dir string) {
	left, _ := filepath.Glob(filepath.Join(dir, ".*.tmp-*"))
	for _, f := range left {
		_ = os.Remove(f)
	}
}

func fileExists(p string) bool { _, err := os.Stat(p); return err == nil }
