package shell

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

// The picker lists the executable's file name — what the engine matches — and
// not the 15-character, renamable comm.
func TestListProcessNamesUsesTheExecutable(t *testing.T) {
	proc := t.TempDir()
	mk := func(pid, cmdline, comm, exe string) {
		t.Helper()
		dir := filepath.Join(proc, pid)
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "cmdline"), []byte(cmdline), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "comm"), []byte(comm+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		if exe != "" {
			// A dangling link is fine: Readlink does not follow it.
			if err := os.Symlink(exe, filepath.Join(dir, "exe")); err != nil {
				t.Fatal(err)
			}
		}
	}
	mk("100", "/usr/lib/firefox/firefox\x00-contentproc", "Isolated Web Co", "/usr/lib/firefox/firefox")
	mk("101", "/opt/google/chrome/chrome_crashpad_handler\x00", "chrome_crashpad", "/opt/google/chrome/chrome_crashpad_handler")
	mk("102", "/usr/share/discord/Discord\x00", "Discord", "/usr/share/discord/Discord (deleted)")
	mk("103", "/usr/sbin/sshd\x00", "sshd", "") // someone else's: no readable link
	mk("104", "", "kworker/3:1H", "")           // kernel thread
	if err := os.MkdirAll(filepath.Join(proc, "self"), 0o755); err != nil {
		t.Fatal(err)
	}

	got := listProcessNames(proc)
	want := []string{"chrome_crashpad_handler", "Discord", "firefox", "sshd"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("listProcessNames = %v, want %v", got, want)
	}
}
