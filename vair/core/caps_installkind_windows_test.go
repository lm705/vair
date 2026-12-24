//go:build windows

package core

import (
	"os"
	"path/filepath"
	"testing"
)

// A copy the setup program installed is updated by the setup program, however
// writable its folder is: the engines beside it in bin\ are part of the update,
// and an elevated Vair can write to Program Files.
func TestASetupInstalledCopyIsUpdatedByTheSetupProgram(t *testing.T) {
	dir := t.TempDir()
	if installedBySetup(dir) {
		t.Fatal("an empty folder counted as installed")
	}
	if err := os.WriteFile(filepath.Join(dir, "unins000.dat"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if !installedBySetup(dir) {
		t.Fatal("the setup program's uninstaller was not recognised")
	}
}
