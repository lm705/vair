package core

import (
	"runtime"
	"testing"
)

func goosArch() string { return runtime.GOOS + "/" + runtime.GOARCH }

// A manifest with no assets must behave exactly as it did before the field
// existed — that is what lets this ship ahead of any published manifest.
func TestPickAssetFallsBackToTopLevel(t *testing.T) {
	m := &updateManifest{Version: "9.9.9", URL: "https://x/Vair.exe", SHA256: "abc"}
	a, ok := m.pickAsset(platformCaps().SelfUpdate)
	if runtime.GOOS == "windows" {
		if !ok || a.URL != "https://x/Vair.exe" || a.SHA256 != "abc" {
			t.Fatalf("windows should fall back to url/sha256, got %+v ok=%v", a, ok)
		}
		return
	}
	// Elsewhere the top-level URL is a Windows .exe, and handing that to a Linux
	// user as "your update" is precisely the bug this replaces.
	if ok {
		t.Fatalf("non-windows must not claim the Windows build, got %+v", a)
	}
}

// A platform entry wins over the top-level one.
func TestPickAssetPrefersPlatformEntry(t *testing.T) {
	m := &updateManifest{
		URL: "https://x/Vair.exe", SHA256: "abc",
		Assets: map[string]updateAsset{goosArch(): {URL: "https://x/plain", SHA256: "p"}},
	}
	a, ok := m.pickAsset(platformCaps().SelfUpdate)
	if !ok || a.URL != "https://x/plain" || a.SHA256 != "p" {
		t.Fatalf("got %+v ok=%v", a, ok)
	}
}

// And the install-kind entry wins over the plain platform one, so a packaged
// build is pointed at the package rather than at something it cannot use.
func TestPickAssetPrefersInstallKind(t *testing.T) {
	const kind = "deb" // a packaged Linux install; unreachable from a test binary
	m := &updateManifest{
		Assets: map[string]updateAsset{
			goosArch():              {URL: "https://x/plain"},
			goosArch() + "/" + kind: {URL: "https://x/kind"},
		},
	}
	a, ok := m.pickAsset(kind)
	if !ok || a.URL != "https://x/kind" {
		t.Fatalf("got %+v ok=%v, want the %q entry", a, ok, kind)
	}
}

// A copy the setup program installed is offered the setup program or
// nothing — never the portable exe, which the plain entry and the top-level
// url both are.
func TestPickAssetInstallerNeverGetsThePortableExe(t *testing.T) {
	m := &updateManifest{
		URL: "https://x/Vair.exe", SHA256: "abc",
		Assets: map[string]updateAsset{goosArch(): {URL: "https://x/plain"}},
	}
	if a, ok := m.pickAsset("installer"); ok {
		t.Fatalf("got %+v, want nothing", a)
	}
	m.Assets[goosArch()+"/installer"] = updateAsset{URL: "https://x/setup.exe", SHA256: "s"}
	if a, ok := m.pickAsset("installer"); !ok || a.URL != "https://x/setup.exe" {
		t.Fatalf("got %+v ok=%v, want the setup program", a, ok)
	}
}
