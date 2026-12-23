package core

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"vair/internal/osutil"
)

// isolateTabs gives a test a data folder, a database and a tab list of its own.
func isolateTabs(t *testing.T, tabs ...Tab) {
	t.Helper()
	isolateSettings(t)
	s, err := openConfigStore()
	if err != nil {
		t.Fatal(err)
	}
	prevStore := store
	store = s
	state.mu.Lock()
	prevTabs, prevEntries, prevActive := state.tabs, state.tabEntries, state.activeTab
	state.tabs = append([]Tab{{ID: "main", Name: "Sources", IsMain: true}}, tabs...)
	state.tabEntries = map[string][]*ConfigEntry{}
	state.mu.Unlock()
	tabsFile.held.Store(false)
	t.Cleanup(func() {
		store = prevStore
		s.db.Close()
		state.mu.Lock()
		state.tabs, state.tabEntries, state.activeTab = prevTabs, prevEntries, prevActive
		state.mu.Unlock()
		memInvalidate("")
	})
}

// startAgain is what a start does with the tab list and the database.
func startAgain() {
	state.mu.Lock()
	state.tabs = []Tab{{ID: "main", Name: "Sources", IsMain: true}}
	state.tabEntries = map[string][]*ConfigEntry{}
	state.mu.Unlock()
	loadTabs()
	recoverOrphanTabs()
	loadConfigsIntoMemory()
	saveTabs()
}

func tabNames() string {
	state.mu.RLock()
	defer state.mu.RUnlock()
	var out []string
	for _, t := range state.tabs {
		out = append(out, t.Name)
	}
	return strings.Join(out, " ")
}

// A tab list that cannot be read comes back from the copy of the last start
// that read it, with the sources in it; it was written over by the next change
// of any tab. The unreadable file stays beside it.
func TestAnUnreadableTabListComesBackFromItsCopy(t *testing.T) {
	isolateTabs(t, Tab{ID: "tab-1-1", Name: "Mine", Closable: true, SourceURLs: []string{"https://example.com/sub"}})
	saveTabs()
	startAgain() // takes the copy
	if err := os.WriteFile(tabsFile.path(), []byte(`{"tabs": [{"id": "ta`), 0o600); err != nil {
		t.Fatal(err)
	}
	startAgain()
	if got := tabNames(); got != "Sources Mine" {
		t.Errorf("tabs %q", got)
	}
	if u := TabDetail("tab-1-1").SourceURLs; len(u) != 1 {
		t.Errorf("sources %q", u)
	}
	if b, _ := os.ReadFile(tabsFile.path() + ".broken"); !strings.HasSuffix(string(b), `"ta`) {
		t.Errorf("kept %q", b)
	}
	if n := tabsFile.notice(false); !strings.Contains(n, "tabs.json.broken") {
		t.Errorf("notice %q", n)
	}
	startAgain()
	if got := tabNames(); got != "Sources Mine" {
		t.Errorf("after one more start: %q", got)
	}
}

// With no copy either, the tabs whose configurations are in the database come
// back at that same start: they used to be missing until another one.
func TestWithoutACopyTheConfigurationsStillComeBack(t *testing.T) {
	isolateTabs(t)
	if err := store.rewriteTabAtomic("tab-1-1", rowsOf("vless://u@192.0.2.1:443?type=tcp#A")); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(tabsFile.path(), []byte("not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	startAgain()
	if got := tabNames(); got != "Sources Recovered 1" {
		t.Errorf("tabs %q", got)
	}
	if n := tabRows("tab-1-1"); n != 1 {
		t.Errorf("%d rows", n)
	}
}

// Set aside at a start whose save failed, the list still comes from the copy
// at the next one.
func TestTheCopyIsUsedWhenTheFileWasSetAsideAndNeverWritten(t *testing.T) {
	isolateTabs(t, Tab{ID: "tab-1-1", Name: "Mine", Closable: true})
	saveTabs()
	startAgain()
	if err := os.Rename(tabsFile.path(), tabsFile.path()+".broken"); err != nil {
		t.Fatal(err)
	}
	startAgain()
	if got := tabNames(); got != "Sources Mine" {
		t.Errorf("tabs %q", got)
	}
}

// Many saves at once: the file is whole and holds the last state.
func TestSavesOfTheTabListTakeTurns(t *testing.T) {
	isolateTabs(t, Tab{ID: "tab-1-1", Name: "0", Closable: true})
	var wg sync.WaitGroup
	for i := 1; i <= 40; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			RenameTab("tab-1-1", fmt.Sprint(i))
		}(i)
	}
	wg.Wait()
	data, err := os.ReadFile(tabsFile.path())
	if err != nil {
		t.Fatal(err)
	}
	var pd persistedData
	if err := json.Unmarshal(data, &pd); err != nil {
		t.Fatal(err)
	}
	if got, want := pd.Tabs[1].Name, TabDetail("tab-1-1").Name; got != want {
		t.Errorf("the file has %q, the program %q", got, want)
	}
}

// The temporary file of a save a crash cut off goes at the next start; one
// being written now stays.
func TestTemporaryFilesOfOldSavesAreRemoved(t *testing.T) {
	isolateTabs(t)
	dir := filepath.Dir(tabsFile.path())
	old, fresh := filepath.Join(dir, ".tabs.json.tmp-123"), filepath.Join(dir, ".tabs.json.tmp-124")
	for _, p := range []string{old, fresh} {
		if err := os.WriteFile(p, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	past := time.Now().Add(-time.Hour)
	if err := os.Chtimes(old, past, past); err != nil {
		t.Fatal(err)
	}
	loadTabs()
	if osutil.FileExists(old) {
		t.Error("the old one is still there")
	}
	if !osutil.FileExists(fresh) {
		t.Error("the fresh one is gone")
	}
}

// Two tabs with one ID, in an edited file, are two tabs.
func TestTabsOfAFileHaveIDsOfTheirOwn(t *testing.T) {
	saved := []persistedTab{{ID: "main"}, {ID: "a", Name: "1"}, {ID: "a", Name: "2"}, {Name: "3"}, {Name: "4"}}
	fixTabIDs(saved)
	seen := map[string]bool{}
	for _, pt := range saved {
		if pt.ID == "" || seen[pt.ID] {
			t.Errorf("tab %q has ID %q", pt.Name, pt.ID)
		}
		seen[pt.ID] = true
	}
}
