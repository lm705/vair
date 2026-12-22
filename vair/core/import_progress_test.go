package core

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"testing"
)

// An import of a big backup says what it is doing the whole time: reading the
// file, reading the configurations back (counting), saving them (counting),
// and where it came from when it is done — and what it saved is what the file
// held.
func TestAnImportReportsEveryPhase(t *testing.T) {
	s, err := openConfigStore() // under the test root (TestMain)
	if err != nil {
		t.Fatal(err)
	}
	prevStore := store
	store = s
	state.mu.Lock()
	prevTabs, prevEntries, prevActive := state.tabs, state.tabEntries, state.activeTab
	state.mu.Unlock()
	settingsMu.Lock()
	prevSettings := appSettings
	settingsMu.Unlock()
	var mu sync.Mutex
	var seen []BackupProgress
	backupProgressSeen = func(p BackupProgress) {
		mu.Lock()
		seen = append(seen, p)
		mu.Unlock()
	}
	t.Cleanup(func() {
		backupProgressSeen = nil
		store = prevStore
		s.db.Close()
		state.mu.Lock()
		state.tabs, state.tabEntries, state.activeTab = prevTabs, prevEntries, prevActive
		state.entries = state.tabEntries[prevActive]
		state.mu.Unlock()
		settingsMu.Lock()
		appSettings = prevSettings
		settingsMu.Unlock()
	})

	const n = 5000
	var configs []string
	for i := 0; i < n; i++ {
		configs = append(configs, fmt.Sprintf("vless://11111111-1111-1111-1111-%012d@10.0.%d.%d:443?type=tcp&security=none#c%d", i, i/250, i%250, i))
	}
	doc := settingsExport{
		Version: settingsExportVersion, ExportedAt: "2026-10-03T12:00:00Z", AppName: "Vair",
		AppSettings: prevSettings,
		Tabs: []persistedTab{
			{ID: "main", Name: "Sources"},
			{ID: "imp", Name: "Imported", Configs: configs},
		},
	}
	body, _ := json.Marshal(doc)
	path := filepath.Join(t.TempDir(), "backup.json")
	if err := os.WriteFile(path, body, 0o600); err != nil {
		t.Fatal(err)
	}

	if res := ImportSettingsFromFile(path, true); res != "" {
		t.Fatalf("import: %s", res)
	}

	mu.Lock()
	defer mu.Unlock()
	if len(seen) == 0 || seen[0].Op != "import" || seen[0].Phase != "read" || !seen[0].Running {
		t.Fatalf("did not start by reading the file: %+v", seen)
	}
	last := seen[len(seen)-1]
	if last.Running || last.Path != path || last.Done != n || last.Total != n || last.Error != "" {
		t.Fatalf("ended as %+v", last)
	}
	counts := map[string][]int{}
	order := []string{}
	for _, p := range seen[:len(seen)-1] {
		if !p.Running || p.Op != "import" {
			t.Fatalf("an update before the end says it is not running: %+v", p)
		}
		if len(order) == 0 || order[len(order)-1] != p.Phase {
			order = append(order, p.Phase)
		}
		counts[p.Phase] = append(counts[p.Phase], p.Done)
	}
	if fmt.Sprint(order) != "[read parse save]" {
		t.Fatalf("phases %v, want read, parse, save", order)
	}
	for _, ph := range []string{"parse", "save"} {
		c := counts[ph]
		if len(c) < 3 || c[0] != 0 {
			t.Fatalf("%s counted %v — not from zero, or hardly at all", ph, c)
		}
		for i := 1; i < len(c); i++ {
			if c[i] <= c[i-1] || c[i] > n {
				t.Fatalf("%s count went %v", ph, c)
			}
		}
	}

	if got, _ := s.tabCount("imp"); got != n {
		t.Fatalf("%d rows saved, want %d", got, n)
	}
	state.mu.RLock()
	ents := state.tabEntries["imp"]
	state.mu.RUnlock()
	if len(ents) != n || ents[0].Index != 0 || ents[n-1].Index != n-1 || ents[n-1].Raw != configs[n-1] {
		t.Fatalf("in memory: %d entries", len(ents))
	}
}
