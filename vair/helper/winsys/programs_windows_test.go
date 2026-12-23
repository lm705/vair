package winsys

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The system's programs are started from Windows' own folders whatever PATH
// and SystemRoot say.
func TestSystemProgramsAreWindowsOwn(t *testing.T) {
	planted := t.TempDir()
	t.Setenv("PATH", planted)
	t.Setenv("SystemRoot", planted)
	for _, p := range []string{SystemProgram("netsh.exe"), SystemProgram("PING.EXE"), SystemProgram("rundll32.exe"), PowerShell(), Explorer()} {
		if !filepath.IsAbs(p) || strings.HasPrefix(p, planted) {
			t.Errorf("%q is not in a folder of Windows", p)
		}
		if _, err := os.Stat(p); err != nil {
			t.Errorf("%v", err)
		}
	}
}
