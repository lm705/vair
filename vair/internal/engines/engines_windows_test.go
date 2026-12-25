package engines

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"vair/core"
	"vair/helper/winsys"
)

// An engine changed past its first bytes is not the one this build carries.
func TestNeedsExtractReadsTheWholeFile(t *testing.T) {
	src := make([]byte, 4096)
	for i := range src {
		src[i] = byte(i)
	}
	dst := filepath.Join(t.TempDir(), "sing-box.exe")
	if err := os.WriteFile(dst, src, 0o600); err != nil {
		t.Fatal(err)
	}
	if needsExtract(dst, src) {
		t.Fatal("the same file would be written again")
	}
	changed := append([]byte(nil), src...)
	changed[3000] ^= 0xff
	if err := os.WriteFile(dst, changed, 0o600); err != nil {
		t.Fatal(err)
	}
	if !needsExtract(dst, src) {
		t.Fatal("a file changed at byte 3000 passed for the engine")
	}
}

// Engines in a folder opened through a junction are registered by the name
// Windows reports for them once they run. By the junction's, the rule that keeps
// the tests off the tunnel matched nothing, and they went through the VPN.
func TestEnginesInALinkedFolderAreRegisteredByTheirRealPath(t *testing.T) {
	top := t.TempDir()
	real, link := filepath.Join(top, "real"), filepath.Join(top, "link")
	if err := os.Mkdir(real, 0o755); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command("cmd", "/c", "mklink", "/J", link, real).CombinedOutput(); err != nil {
		t.Skipf("no junction here: %v %s", err, out)
	}
	defer os.Remove(link) //nolint:errcheck // the link, not the folder
	defer core.SetEngines("", "")
	defer core.SetBinDir("")
	useEngines(link)
	if got, want := core.SingboxPath(), filepath.Join(winsys.RealPath(real), "sing-box.exe"); got != want {
		t.Fatalf("registered %s, want %s", got, want)
	}
}
