package shell

import (
	"os"
	"path/filepath"
	"testing"
)

func TestExecLineNamesOnePath(t *testing.T) {
	for in, want := range map[string]string{
		`/usr/bin/vair`:          `"/usr/bin/vair"`,
		`/home/u/My Apps/Vair`:   `"/home/u/My Apps/Vair"`,
		`/home/u/100%/a"b$c/d\e`: `"/home/u/100%%/a\\"b\\$c/d\\\\e"`,
	} {
		if got := execQuote(in); got != want {
			t.Errorf("%s is written %s, want %s", in, got, want)
		}
	}
}

// An entry the user has switched off in the desktop's settings is not switched
// on again at the next start.
func TestAutostartSwitchedOffByTheDesktopStaysOff(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	if err := ApplyAutostart(true); err != nil {
		t.Fatal(err)
	}
	if off, err := ReconcileAutostart(true); off || err != nil {
		t.Fatalf("Vair's own entry reads as switched off (%v, %v)", off, err)
	}
	for _, line := range []string{"X-GNOME-Autostart-enabled=false", "Hidden=true"} {
		entry := "[Desktop Entry]\nType=Application\nExec=vair\n" + line + "\n"
		if err := os.WriteFile(autostartPath(), []byte(entry), 0o600); err != nil {
			t.Fatal(err)
		}
		if off, err := ReconcileAutostart(true); !off || err != nil {
			t.Errorf("%s: %v, %v", line, off, err)
		}
		if _, err := os.Stat(autostartPath()); !os.IsNotExist(err) {
			t.Errorf("%s: the entry is still there", line)
		}
	}
}

// Only Vair's own line of the user's choices is touched, and a link to the file
// stays a link.
func TestMimeappsKeepsTheUsersLines(t *testing.T) {
	dir, dotfiles := t.TempDir(), t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", dir)
	const mine = "# mine\n[Default Applications]\ntext/html=firefox.desktop\n\n[Added Associations]\nimage/png=gimp.desktop;\n"
	target := filepath.Join(dotfiles, "mimeapps.list")
	if err := os.WriteFile(target, []byte(mine), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, mimeappsPath()); err != nil {
		t.Fatal(err)
	}
	text := func() string {
		data, err := os.ReadFile(target)
		if err != nil {
			t.Fatal(err)
		}
		return string(data)
	}
	if err := setMimeappsKey("Default Applications", schemeKey, desktopFileName); err != nil {
		t.Fatal(err)
	}
	if got := mimeappsKey(text(), "Default Applications", schemeKey); got != desktopFileName {
		t.Errorf("the default reads %q", got)
	}
	if err := setMimeappsKey("Default Applications", schemeKey, ""); err != nil {
		t.Fatal(err)
	}
	if text() != mine {
		t.Errorf("the file is now\n%s", text())
	}
	if st, err := os.Lstat(mimeappsPath()); err != nil || st.Mode()&os.ModeSymlink == 0 {
		t.Error("the link was replaced with a file")
	}
}
