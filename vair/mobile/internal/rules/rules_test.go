package rules

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"vair/mobile/internal/settings"
)

var all = []settings.Settings{
	{Mode: settings.Countries, Countries: settings.Known},
	{Mode: settings.BlockedInRU},
	{Mode: settings.BlockedInCN},
}

// Every list a mode goes by is in the app, and is one that Replace would take.
func TestTheAppHasThemAll(t *testing.T) {
	if _, err := files.ReadFile("files/date"); err != nil {
		t.Skip("built without the lists: run lists.sh")
	}
	dir := t.TempDir()
	for _, s := range all {
		if err := Prepare(dir, s); err != nil {
			t.Error(s.Mode, err)
		}
		for _, l := range Of(s) {
			data, err := os.ReadFile(filepath.Join(dir, l.File))
			if err != nil {
				t.Error(err)
				continue
			}
			if l.Age(dir, time.Now()) < time.Hour {
				t.Errorf("%s: as new as its file, and would not be loaded anew", l.File)
			}
			if err := l.Replace(dir, data); err != nil {
				t.Errorf("%s: %v", l.File, err)
			}
			for _, bad := range []string{"", "<!DOCTYPE html><title>Sign in</title>", " \n<html>"} {
				if err := l.Replace(dir, []byte(bad)); err == nil {
					t.Errorf("%s: %q was taken", l.File, bad)
				}
			}
		}
	}
	if Of(settings.Settings{}.Full()) != nil {
		t.Error("the usual mode needs no lists")
	}
}

// A list loaded since stays when the app starts, and one older than the app's
// gives way.
func TestTheNewerOneStays(t *testing.T) {
	if _, err := files.ReadFile("files/date"); err != nil {
		t.Skip("built without the lists: run lists.sh")
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "gfw.txt")
	for _, c := range []struct {
		at   time.Time
		kept bool
	}{{time.Now(), true}, {time.Unix(1, 0), false}} {
		if err := os.WriteFile(path, []byte("mine"), 0o600); err != nil {
			t.Fatal(err)
		}
		_ = os.Chtimes(path, c.at, c.at)
		if err := Prepare(dir, settings.Settings{Mode: settings.BlockedInCN}); err != nil {
			t.Fatal(err)
		}
		if data, _ := os.ReadFile(path); (string(data) == "mine") != c.kept {
			t.Errorf("of %v: kept %v", c.at, !c.kept)
		}
	}
}
