package core

import (
	"os"
	"reflect"
	"testing"
)

func TestBlocklistURLsMigrationAndMerge(t *testing.T) {
	settingsMu.Lock()
	saved := appSettings
	settingsMu.Unlock()
	savedBin := binDir
	defer func() {
		settingsMu.Lock()
		appSettings = saved
		settingsMu.Unlock()
		binDir = savedBin
	}()

	// Legacy single URL, new list empty → falls back to the single URL.
	settingsMu.Lock()
	appSettings.BlocklistURL = "http://legacy/list.txt"
	appSettings.BlocklistURLs = nil
	appSettings.BlocklistURLsDisabled = false
	settingsMu.Unlock()
	if got := blocklistURLs(); !reflect.DeepEqual(got, []string{"http://legacy/list.txt"}) {
		t.Fatalf("legacy fallback: %v", got)
	}

	// New list set → wins over the legacy single URL.
	settingsMu.Lock()
	appSettings.BlocklistURLs = []string{"http://a/x.txt", "  ", "http://b/y.txt"}
	settingsMu.Unlock()
	if got := blocklistURLs(); !reflect.DeepEqual(got, []string{"http://a/x.txt", "http://b/y.txt"}) {
		t.Fatalf("list wins + trims: %v", got)
	}

	// Disabled → nil regardless.
	settingsMu.Lock()
	appSettings.BlocklistURLsDisabled = true
	settingsMu.Unlock()
	if got := blocklistURLs(); got != nil {
		t.Fatalf("disabled must be nil: %v", got)
	}
	settingsMu.Lock()
	appSettings.BlocklistURLsDisabled = false
	settingsMu.Unlock()

	// Per-URL cache files merge; a removed URL's stale file is ignored.
	dir := t.TempDir()
	binDir = dir
	writeList := func(url, body string) {
		if err := os.WriteFile(customBlocklistPathFor(url), []byte(body), 0644); err != nil {
			t.Fatal(err)
		}
	}
	writeList("http://a/x.txt", "a1.com\na2.com\n")
	writeList("http://b/y.txt", "b1.com\n")
	writeList("http://removed/z.txt", "stale.com\n") // not in the current list
	got := customBlocklistDomains()
	want := []string{"a1.com", "a2.com", "b1.com"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("merge = %v, want %v (stale file must be ignored)", got, want)
	}
	// Distinct URLs must map to distinct cache files.
	if customBlocklistPathFor("http://a/x.txt") == customBlocklistPathFor("http://b/y.txt") {
		t.Fatal("distinct URLs collided on the same cache file")
	}
}
