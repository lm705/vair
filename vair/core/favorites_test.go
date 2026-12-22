package core

import (
	"testing"
	"vair/internal/link"
)

// A star outlives the configuration it was put on, and until now nothing in the
// program could see the ones left behind. The list has to tell the two apart:
// what a tab still holds, and what nothing does.
func TestFavoritesShowWhatIsStillThereAndWhatIsNot(t *testing.T) {
	const tab = "favorites-test"
	withScratchTab(t, tab)
	PasteChunk(tab, configLines("ALIVE"))
	alive, ok := memEntry(tab, 0)
	if !ok {
		t.Fatal("the pasted config is not there")
	}
	gone := "vless://dead-uuid@gone.example.com:443?type=tcp&security=none"

	settingsMu.Lock()
	saved := appSettings.Favorites
	appSettings.Favorites = []string{link.NodeBody(alive.snap().Raw), gone, gone}
	settingsMu.Unlock()
	t.Cleanup(func() { settingsMu.Lock(); appSettings.Favorites = saved; settingsMu.Unlock() })

	list := Favorites()
	if len(list) != 2 {
		t.Fatalf("favorites = %d, want 2 — the repeat is the same star", len(list))
	}
	if !list[0].Present || list[0].Name == "" {
		t.Errorf("first = %+v, want the one a tab still holds, named", list[0])
	}
	if list[1].Present {
		t.Errorf("second = %+v, want it marked as found nowhere", list[1])
	}
	if list[1].Host == "" {
		t.Errorf("a favorite with no row must still say what it points at: %+v", list[1])
	}

	// Both stored copies go: they are one star, and leaving one behind would
	// bring the row back on the next open.
	if n := RemoveFavorites([]string{gone}); n != 2 {
		t.Errorf("removed %d, want both stored copies of the one star", n)
	}
	if list = Favorites(); len(list) != 1 || !list[0].Present {
		t.Errorf("after the cleanup: %+v, want only the live one", list)
	}
	if n := RemoveFavorites(nil); n != 0 {
		t.Errorf("removing nothing removed %d", n)
	}
}
