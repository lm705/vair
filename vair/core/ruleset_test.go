package core

import (
	"path/filepath"
	"strings"
	"testing"
)

// Rule-sets and blocklists are REWRITTEN by the refresher, so they must resolve
// against the writable ruleSetDir once the shell sets one. On Linux the engines
// come from a root-owned package directory; if these paths kept following binDir
// the refresher would fail on every write — silently, because
// singboxCountryRuleSets skips rule-set files that aren't there by design.
func TestRuleSetPathsFollowRuleSetDir(t *testing.T) {
	savedBin, savedRS := binDir, ruleSetDir
	t.Cleanup(func() { binDir, ruleSetDir = savedBin, savedRS })

	binDir = filepath.Join("readonly", "package", "bin")
	ruleSetDir = filepath.Join("writable", "rulesets")

	if got := ruRuleSetLocalPath("geoip-ru.srs"); !strings.HasPrefix(got, ruleSetDir) {
		t.Errorf("ruRuleSetLocalPath = %q, want it under ruleSetDir %q", got, ruleSetDir)
	}
	if got := customBlocklistPathFor("https://example.com/list.txt"); !strings.HasPrefix(got, ruleSetDir) {
		t.Errorf("customBlocklistPathFor = %q, want it under ruleSetDir %q", got, ruleSetDir)
	}
}

// With no dedicated rule-set dir set — Windows, where both are the same folder,
// and the existing tests, which only assign binDir — the paths must keep
// resolving exactly as before. This is what makes the split a no-op on Windows.
func TestRuleSetPathsFallBackToBinDir(t *testing.T) {
	savedBin, savedRS := binDir, ruleSetDir
	t.Cleanup(func() { binDir, ruleSetDir = savedBin, savedRS })

	binDir = filepath.Join("some", "bin")
	ruleSetDir = ""

	if got, want := ruRuleSetLocalPath("gfw.txt"), filepath.Join(binDir, "gfw.txt"); got != want {
		t.Errorf("ruRuleSetLocalPath = %q, want %q", got, want)
	}
	if got := customBlocklistPathFor("https://example.com/list.txt"); !strings.HasPrefix(got, binDir) {
		t.Errorf("customBlocklistPathFor = %q, want it under binDir %q", got, binDir)
	}
}

// The same URL must always map to the same cache file, and two different URLs
// must never collide — the hash is what keeps multiple "through VPN (URL)"
// sources from overwriting each other.
func TestCustomBlocklistPathIsStableAndDistinct(t *testing.T) {
	savedRS := ruleSetDir
	t.Cleanup(func() { ruleSetDir = savedRS })
	ruleSetDir = "rs"

	a1 := customBlocklistPathFor("https://example.com/a.txt")
	a2 := customBlocklistPathFor("  https://example.com/a.txt  ") // surrounding space is trimmed
	b := customBlocklistPathFor("https://example.com/b.txt")

	if a1 != a2 {
		t.Errorf("same URL gave two paths: %q vs %q", a1, a2)
	}
	if a1 == b {
		t.Errorf("different URLs collided on %q", a1)
	}
}
