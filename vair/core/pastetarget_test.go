package core

import (
	"encoding/base64"
	"strings"
	"testing"
)

// A paste goes to the tab the window shows, even when the program has not heard
// of the click on that tab yet; Sources and a tab that is gone take none.
func TestPasteTarget(t *testing.T) {
	state.mu.Lock()
	tabs, active := state.tabs, state.activeTab
	state.tabs = []Tab{{ID: "main", IsMain: true}, {ID: "t1", Name: "Tab 1"}, {ID: "t2", Name: "Tab 2"}}
	state.mu.Unlock()
	defer func() {
		state.mu.Lock()
		state.tabs, state.activeTab = tabs, active
		state.mu.Unlock()
	}()
	for _, c := range []struct{ active, shown, want string }{
		{"t1", "t1", "t1"},
		{"t1", "t2", "t2"},
		{"main", "t2", "t2"},
		{"main", "main", "t1"},
		{"t2", "gone", "t1"},
	} {
		state.mu.Lock()
		state.activeTab = c.active
		state.mu.Unlock()
		if got := PasteTarget(c.shown); got != c.want || ActiveTab() != c.want {
			t.Errorf("active %s, shown %s: the paste goes to %s with %s active, want %s", c.active, c.shown, got, ActiveTab(), c.want)
		}
	}
}

// What the window shows before it takes a link is what the paste then adds: a
// list in base64 too, which it used to call no configurations at all.
func TestReadPasteSaysWhatAPasteAdds(t *testing.T) {
	var lines []string
	for _, n := range []string{"one", "two", "three", "four", "five", "six"} {
		lines = append(lines, "trojan://secret@"+n+".example.com:443?security=tls#"+n)
	}
	list := strings.Join(lines, "\n")
	for name, raw := range map[string]string{
		"as text":   "a note\n" + list,
		"in base64": base64.StdEncoding.EncodeToString([]byte(list)),
	} {
		got := ReadPaste(raw)
		if got.Configs != 6 || len(got.Names) != pasteNamesShown {
			t.Errorf("%s: %d configurations, %d named", name, got.Configs, len(got.Names))
			continue
		}
		if got.Names[0] != (PastedName{Name: "one", Protocol: "trojan"}) {
			t.Errorf("%s: the first is %+v", name, got.Names[0])
		}
	}
	if got := ReadPaste("https://example.com is a page"); got.Configs != 0 {
		t.Errorf("a sentence holds %d configurations", got.Configs)
	}
}
