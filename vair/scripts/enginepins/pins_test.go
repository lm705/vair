// Package enginepins holds no code, only a check that the two engine scripts,
// download-engines.ps1 (Windows PowerShell) and download-engines.sh (bash, any
// OS), pin the same engine versions and the same SHA-256 for every Windows file.
// Both can build a Windows release, so a pin bumped in one and not the other
// would make the result depend on which script ran.
package enginepins

import (
	"os"
	"path/filepath"
	"regexp"
	"testing"
)

func read(t *testing.T, name string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("..", name))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// one returns the single submatch of re in s.
func one(t *testing.T, s, what string, re *regexp.Regexp) string {
	t.Helper()
	m := re.FindAllStringSubmatch(s, -1)
	if len(m) != 1 {
		t.Fatalf("%s: want exactly one match of %s, got %d", what, re, len(m))
	}
	return m[0][1]
}

// pairs collects name → sha256 from every match of re (two submatches).
func pairs(s string, re *regexp.Regexp) map[string]string {
	out := map[string]string{}
	for _, m := range re.FindAllStringSubmatch(s, -1) {
		out[m[1]] = m[2]
	}
	return out
}

func TestEngineScriptsPinTheSameVersions(t *testing.T) {
	ps, sh := read(t, "download-engines.ps1"), read(t, "download-engines.sh")
	for _, c := range []struct{ engine, ps, sh string }{
		{"xray", `(?m)^\$PinnedXray\s*=\s*"(v[^"]+)"`, `(?m)^PINNED_XRAY=(v\S+)`},
		{"sing-box", `(?m)^\$PinnedSingbox\s*=\s*"(v[^"]+)"`, `(?m)^PINNED_SINGBOX=(v\S+)`},
		{"zapret2", `(?m)^\$PinnedZapret\s*=\s*"(v[^"]+)"`, `(?m)^PINNED_ZAPRET=(v\S+)`},
	} {
		p := one(t, ps, "download-engines.ps1", regexp.MustCompile(c.ps))
		s := one(t, sh, "download-engines.sh", regexp.MustCompile(c.sh))
		if p != s {
			t.Errorf("%s: download-engines.ps1 pins %s, download-engines.sh pins %s", c.engine, p, s)
		}
	}
}

func TestEngineScriptsPinTheSameHashes(t *testing.T) {
	ps, sh := read(t, "download-engines.ps1"), read(t, "download-engines.sh")

	// Release archives: every one the PowerShell script pins (all Windows) must
	// be pinned in the bash script with the same hash.
	psArchives := pairs(ps, regexp.MustCompile(`(?m)^\s*"([\w.-]+/[\w.-]+/v[^/"]+/[^"]+)"\s*=\s*"([0-9a-f]{64})"`))
	shArchives := pairs(sh, regexp.MustCompile(`(?m)^\s*([\w.-]+/[\w.-]+/v[^/)]+/[^)]+)\)\s*echo ([0-9a-f]{64})`))
	if len(psArchives) < 3 {
		t.Fatalf("found %d pinned archives in download-engines.ps1, want xray, sing-box and zapret2", len(psArchives))
	}
	for key, want := range psArchives {
		if got, ok := shArchives[key]; !ok {
			t.Errorf("%s: pinned in download-engines.ps1, missing from download-engines.sh", key)
		} else if got != want {
			t.Errorf("%s: download-engines.ps1 has %s, download-engines.sh has %s", key, want, got)
		}
	}

	// The files unpacked from the zapret2 zip, checked one by one.
	psFiles := pairs(ps, regexp.MustCompile(`(?m)^\s*"([\w.-]+\.(?:exe|dll|sys))"\s*=\s*"([0-9a-f]{64})"`))
	shFiles := pairs(sh, regexp.MustCompile(`"([\w.-]+\.(?:exe|dll|sys)):([0-9a-f]{64})"`))
	if len(psFiles) != 4 || len(shFiles) != 4 {
		t.Fatalf("winws2 files: %d in download-engines.ps1, %d in download-engines.sh, want 4 in each", len(psFiles), len(shFiles))
	}
	for name, want := range psFiles {
		if got := shFiles[name]; got != want {
			t.Errorf("%s: download-engines.ps1 has %s, download-engines.sh has %q", name, want, got)
		}
	}
}
