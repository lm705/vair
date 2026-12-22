//go:build windows

package shell

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The uninstaller's request to quit names the copy being removed, and only
// that copy answers it: removing an installed Vair must not close a portable
// one running from somewhere else.
func TestOnlyTheCopyBeingRemovedQuits(t *testing.T) {
	self, err := ownExe()
	if err != nil {
		t.Skip(err)
	}
	cases := []struct {
		args []string
		want bool
	}{
		{[]string{quitForUninstallFlag, self}, true},
		{[]string{quitForUninstallFlag, strings.ToUpper(self)}, true},
		{[]string{quitForUninstallFlag, filepath.Join(os.TempDir(), "other", "Vair.exe")}, false},
		{[]string{quitForUninstallFlag}, false},
		{[]string{self}, false},
		{[]string{"vair://import/x"}, false},
	}
	for _, c := range cases {
		if got := IsQuitForUninstall(c.args); got != c.want {
			t.Errorf("%q: %v, want %v", c.args, got, c.want)
		}
	}
}

// No running copy of the test binary other than this one, and nothing to close.
func TestNothingToCloseIsNotAFailure(t *testing.T) {
	self, err := ownExe()
	if err != nil {
		t.Skip(err)
	}
	line, _ := closeRunningCopy(self)
	if line != "running copy: none" {
		t.Fatalf("%q", line)
	}
}
