package core

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"vair/internal/link"
)

// A redirect is followed and the page it ends on is judged. Stopping at the
// redirect read every 3xx as "opens".
func TestTheServiceCheckJudgesWhereARedirectEnds(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/to-unavailable", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/unavailable?country=xx", http.StatusFound)
	})
	mux.HandleFunc("/unavailable", func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("sorry")) })
	mux.HandleFunc("/to-forbidden", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/forbidden", http.StatusFound)
	})
	mux.HandleFunc("/forbidden", func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusForbidden) })
	mux.HandleFunc("/to-home", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/home", http.StatusFound)
	})
	mux.HandleFunc("/home", func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("welcome")) })
	srv := httptest.NewServer(mux)
	defer srv.Close()
	client := unlockClient(http.DefaultTransport.(*http.Transport).Clone())

	cases := []struct {
		svc  unlockService
		want unlockState
	}{
		{unlockService{URL: srv.URL + "/to-unavailable", BlockedIf: []string{"/unavailable"}}, unlockBlocked},
		{unlockService{URL: srv.URL + "/to-forbidden"}, unlockBlocked},
		{unlockService{URL: srv.URL + "/to-home"}, unlockOpen},
	}
	for _, c := range cases {
		if got := probeService(context.Background(), client, c.svc); got != c.want {
			t.Errorf("%s: %s, want %s", c.svc.URL, got, c.want)
		}
	}
}

// Saved services have unique ids and web addresses.
func TestSavedServicesHaveUniqueIdsAndAddresses(t *testing.T) {
	withAutoSettings(t, func(s *AppSettings) { s.UnlockServices = nil })
	SetUnlockServices([]UnlockService{
		{ID: "svc9", Name: "A", URL: "https://a.example/x"},
		{ID: "svc9", Name: "B", URL: "https://b.example/x"},
		{ID: "svc10", Name: "Unfinished", URL: "https://"},
	})
	got := UnlockServices()
	if len(got) != 2 || got[0].ID != "svc9" || got[1].ID != "svc9-2" {
		t.Errorf("services %+v", got)
	}
}

// A rename through the form keeps what was measured; a changed server does not.
func TestARenameThroughTheFormKeepsTheResults(t *testing.T) {
	const tab = "form-rename"
	withScratchTab(t, tab)
	PasteChunk(tab, configLines("AAA"))
	idx, raw := rawOf(tab, "AAA")
	state.mu.Lock()
	state.tabEntries[tab][0].Delay, state.tabEntries[tab][0].PingStatus = 98, StatusOK
	state.mu.Unlock()
	n, err := link.ParseNode(raw)
	if err != nil {
		t.Fatal(err)
	}
	f := link.ConfigToForm(n)
	f.Name = "AAA renamed"
	if e := UpdateConfig(tab, idx, raw, f); e != "" {
		t.Fatalf("UpdateConfig: %s", e)
	}
	state.mu.RLock()
	d, st := state.tabEntries[tab][0].Delay, state.tabEntries[tab][0].PingStatus
	state.mu.RUnlock()
	if d != 98 || st != StatusOK {
		t.Errorf("after a rename: %d %s", d, st)
	}
	_, raw2 := rawOf(tab, "AAA renamed")
	f.Port++
	if e := UpdateConfig(tab, idx, raw2, f); e != "" {
		t.Fatalf("UpdateConfig: %s", e)
	}
	state.mu.RLock()
	st = state.tabEntries[tab][0].PingStatus
	state.mu.RUnlock()
	if st != StatusPending {
		t.Errorf("a changed server kept its old result: %s", st)
	}
}

// A deleted tab comes back with its rows, its place and its candidacy.
func TestADeletedTabCanBeRestored(t *testing.T) {
	const tab = "undo-tab"
	withScratchTab(t, tab)
	PasteChunk(tab, configLines("AAA", "BBB"))
	state.mu.Lock()
	state.tabs[1].Name = "Mine"
	state.mu.Unlock()
	withAutoSettings(t, func(s *AppSettings) { s.AutoTabs = []string{tab} })
	DeleteTab(tab)
	if TabDetail(tab).ID != "" {
		t.Fatal("the tab is still there")
	}
	r := UndoDeleteTab()
	if r.Reason != "" || r.Name != "Mine" {
		t.Fatalf("undo: %+v", r)
	}
	if TabDetail(tab).ID != tab || tabRows(tab) != 2 {
		t.Errorf("restored: %+v, %d rows", TabDetail(tab).ID, tabRows(tab))
	}
	state.mu.RLock()
	pos := -1
	for i, x := range state.tabs {
		if x.ID == tab {
			pos = i
		}
	}
	state.mu.RUnlock()
	settingsMu.RLock()
	auto := append([]string(nil), appSettings.AutoTabs...)
	settingsMu.RUnlock()
	if pos != 1 || len(auto) != 1 || auto[0] != tab {
		t.Errorf("position %d, auto tabs %v", pos, auto)
	}
	if again := UndoDeleteTab(); again.Reason != undoNothing {
		t.Errorf("a second undo: %+v", again)
	}
}

// A deleted tab's rows stay in the store for the minute an Undo is possible in
// — that is what makes the Undo instant on a large tab — and are removed, with
// the tab no longer listed as being deleted, when that minute ends.
func TestADeletedTabsRowsGoWhenTheUndoMinuteEnds(t *testing.T) {
	const tab = "undo-tab-expire"
	s, err := openConfigStore()
	if err != nil {
		t.Fatal(err)
	}
	prev := store
	store = s
	t.Cleanup(func() {
		store = prev
		s.db.Close()
		markTabDeleting(tab, false)
	})
	withScratchTab(t, tab)
	PasteChunk(tab, configLines("AAA", "BBB"))
	if err := s.rewriteTabAtomic(tab, loadTabEntries(tab)); err != nil {
		t.Fatal(err)
	}
	dbRows := func() int { n, _ := s.tabCount(tab); return n }
	DeleteTab(tab)
	if n := dbRows(); n != 2 {
		t.Fatalf("rows during the undo minute: %d, want 2", n)
	}
	if ids := tabsBeingDeleted(); len(ids) != 1 || ids[0] != tab {
		t.Fatalf("being deleted: %v", ids)
	}
	expireTabDelete()
	for i := 0; i < 100 && (dbRows() != 0 || len(tabsBeingDeleted()) != 0); i++ {
		time.Sleep(20 * time.Millisecond)
	}
	if n := dbRows(); n != 0 {
		t.Errorf("rows after the minute: %d", n)
	}
	if ids := tabsBeingDeleted(); len(ids) != 0 {
		t.Errorf("still being deleted: %v", ids)
	}
	if r := UndoDeleteTab(); r.Reason != undoNothing {
		t.Errorf("an undo after the minute: %+v", r)
	}
}

// An Undo within the minute needs nothing written: the rows are where the
// delete left them, and the tab is no longer listed as being deleted.
func TestAnUndoWritesNothingBack(t *testing.T) {
	const tab = "undo-tab-instant"
	s, err := openConfigStore()
	if err != nil {
		t.Fatal(err)
	}
	prev := store
	store = s
	t.Cleanup(func() {
		store = prev
		s.db.Close()
		markTabDeleting(tab, false)
	})
	withScratchTab(t, tab)
	PasteChunk(tab, configLines("AAA", "BBB", "CCC"))
	if err := s.rewriteTabAtomic(tab, loadTabEntries(tab)); err != nil {
		t.Fatal(err)
	}
	DeleteTab(tab)
	if r := UndoDeleteTab(); r.Reason != "" {
		t.Fatalf("undo: %+v", r)
	}
	if n, _ := s.tabCount(tab); n != 3 || tabRows(tab) != 3 {
		t.Errorf("rows: store %d, memory %d", n, tabRows(tab))
	}
	if ids := tabsBeingDeleted(); len(ids) != 0 {
		t.Errorf("still being deleted: %v", ids)
	}
}

// Opening a configuration in the form and saving it changes nothing about how
// it connects: the link written back is the same configuration (link.DedupKey —
// the identity with every field that changes the connection in it).
func TestEditingAConfigKeepsIt(t *testing.T) {
	links := e26Links("") // no xray here: the list without the generated pqv key
	links = append(links,
		"vless://"+e26UUID+"@1.2.3.4:443?type=tcp&security=reality&pbk=k&sid=ab&sni=a.com&pqv=PQ#pqv",
		"vless://"+e26UUID+"@1.2.3.4:443?type=grpc&security=tls&serviceName=g&authority=a.com&vcn=b.com&ech=AAAA#grpc-all",
	)
	for _, raw := range links {
		n := mustNode(t, raw)
		if n.Kind == link.KindHysteria2 || n.Kind == link.KindTUIC {
			continue // their identity is not the stream's; covered by the round trip above
		}
		u, err := link.FormToURL(link.ConfigToForm(n))
		if err != nil {
			t.Errorf("%s: %v", n.Name, err)
			continue
		}
		if link.DedupKey(u) != link.DedupKey(raw) {
			t.Errorf("%s: the edit changed the configuration\n  was: %s\n  now: %s", n.Name, raw, u)
		}
	}
}

// The window finds the connected row by its key: the same server under another
// name, or with its link written another way, is that row on every tab.
func TestNodeKeyIsTheServer(t *testing.T) {
	const a = "vless://" + uuid + "@example.com:443?type=ws&path=%2Fp&security=tls#one"
	const b = "vless://" + uuid + "@example.com:443?security=tls&path=/p&type=ws#two"
	const c = "vless://" + uuid + "@example.com:8443?type=ws&path=%2Fp&security=tls#one"
	if nodeKey(a) != nodeKey(b) {
		t.Error("one server has two keys")
	}
	if nodeKey(a) == nodeKey(c) {
		t.Error("two servers have one key")
	}
	cm := newConnManager()
	cm.state.ConnRaw, cm.state.ChainRaws = a, []string{a, c}
	s := cm.snap()
	if s.ConnKey != nodeKey(b) || len(s.ChainKeys) != 2 || s.ChainKeys[1] != nodeKey(c) {
		t.Errorf("the connection's keys: %q %q", s.ConnKey, s.ChainKeys)
	}
	if len(cm.state.ChainKeys) != 0 {
		t.Error("the keys were written into the state itself")
	}
}
