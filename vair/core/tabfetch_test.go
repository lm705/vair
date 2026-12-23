package core

import (
	"encoding/base64"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func setSources(tabID string, urls ...string) {
	state.mu.Lock()
	tabLocked(tabID).SourceURLs = urls
	state.mu.Unlock()
}

// listServer serves lists by path; one that is not there answers 500. hold, when
// set for a path, keeps the answer until it is closed.
type listServer struct {
	*httptest.Server
	mu    sync.Mutex
	lists map[string]string
	hold  map[string]chan struct{}
	asked map[string]int
}

func newListServer(t *testing.T) *listServer {
	s := &listServer{lists: map[string]string{}, hold: map[string]chan struct{}{}, asked: map[string]int{}}
	s.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		body, ok := s.lists[r.URL.Path]
		hold := s.hold[r.URL.Path]
		s.asked[r.URL.Path]++
		s.mu.Unlock()
		if hold != nil {
			<-hold
		}
		if !ok {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		fmt.Fprint(w, body)
	}))
	t.Cleanup(s.Close)
	return s
}

func (s *listServer) set(path string, body string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if body == "" {
		delete(s.lists, path)
	} else {
		s.lists[path] = body
	}
}

func (s *listServer) holdBack(path string) (release func()) {
	ch := make(chan struct{})
	s.mu.Lock()
	s.hold[path] = ch
	s.mu.Unlock()
	return func() {
		s.mu.Lock()
		delete(s.hold, path)
		s.mu.Unlock()
		close(ch)
	}
}

func (s *listServer) wasAsked(path string) func() bool {
	return func() bool {
		s.mu.Lock()
		defer s.mu.Unlock()
		return s.asked[path] > 0
	}
}

func link1(host, name string) string {
	return "vless://11111111-1111-1111-1111-111111111111@" + host + ":443?type=tcp&security=none#" + name + "\n"
}

// One of a tab's sources does not answer: its configurations stay in their
// place. They used to leave the tab as soon as another source loaded.
func TestASourceThatFailsKeepsItsConfigurations(t *testing.T) {
	isolateTabs(t, Tab{ID: "t", Name: "T", Closable: true})
	s := newListServer(t)
	s.set("/a", link1("192.0.2.1", "A1"))
	s.set("/b", link1("192.0.2.2", "B1")+link1("192.0.2.3", "B2"))
	s.set("/c", link1("192.0.2.4", "C1"))
	setSources("t", s.URL+"/a", s.URL+"/b", s.URL+"/c")
	fetchTab("t", fetchAsked)
	if got := rowNames("t"); got != "A1,B1,B2,C1" {
		t.Fatalf("first load: %s", got)
	}

	s.set("/a", link1("192.0.2.1", "A1")+link1("192.0.2.9", "A2"))
	s.set("/b", "")
	fetchTab("t", fetchAsked)
	if got := rowNames("t"); got != "A1,A2,B1,B2,C1" {
		t.Errorf("with /b down: %s", got)
	}
	if got := fmt.Sprint(indicesOf("t")); got != "[0 1 2 3 4]" {
		t.Errorf("indices %s", got)
	}
	if e := TabDetail("t").Subs[1].Error; e != "HTTP 500" {
		t.Errorf("the reason is %q", e)
	}

	// After a restart as well: the source is in the database with the row.
	startAgainKeepingTabs()
	fetchTab("t", fetchAsked)
	if got := rowNames("t"); got != "A1,A2,B1,B2,C1" {
		t.Errorf("with /b down after a restart: %s", got)
	}

	// It answers again, with less.
	s.set("/b", link1("192.0.2.3", "B2"))
	fetchTab("t", fetchAsked)
	if got := rowNames("t"); got != "A1,A2,B2,C1" {
		t.Errorf("with /b back: %s", got)
	}

	// A source switched off takes its rows with it.
	state.mu.Lock()
	tabLocked("t").SourceDisabled = []string{s.URL + "/b"}
	state.mu.Unlock()
	fetchTab("t", fetchAsked)
	if got := rowNames("t"); got != "A1,A2,C1" {
		t.Errorf("with /b switched off: %s", got)
	}
}

func startAgainKeepingTabs() {
	saveTabs()
	startAgain()
}

// Rows of an earlier version do not say where they came from. While a source is
// down none of them leaves; once every source loads, the list is theirs.
func TestRowsOfNoKnownSourceStayWhileASourceIsDown(t *testing.T) {
	isolateTabs(t, Tab{ID: "t", Name: "T", Closable: true, SourceLoaded: true})
	addRows("t", parseConfigLines(link1("192.0.2.1", "A1")+link1("192.0.2.2", "B1")))
	s := newListServer(t)
	s.set("/a", link1("192.0.2.1", "A1"))
	setSources("t", s.URL+"/a", s.URL+"/b")
	fetchTab("t", fetchAsked)
	if got := rowNames("t"); got != "A1,B1" {
		t.Errorf("with /b down: %s", got)
	}
	s.set("/b", link1("192.0.2.3", "B2"))
	fetchTab("t", fetchAsked)
	if got := rowNames("t"); got != "A1,B2" {
		t.Errorf("with both up: %s", got)
	}
}

// A fetch still running when the tab's sources are changed does not put the old
// ones back, nor their rows.
func TestALateFetchLeavesTheNewSourcesAlone(t *testing.T) {
	isolateTabs(t, Tab{ID: "t", Name: "T", Closable: true})
	s := newListServer(t)
	s.set("/old", link1("192.0.2.1", "Old"))
	s.set("/new", link1("192.0.2.2", "New"))
	release := s.holdBack("/old")
	setSources("t", s.URL+"/old")
	late := make(chan bool)
	go func() { late <- fetchTab("t", fetchAsked) }()
	waitFor(t, "the first fetch", s.wasAsked("/old"))

	SetTabSettings("t", TabSettingsReq{URLs: []string{s.URL + "/new"}})
	waitFor(t, "the new list", func() bool { return rowNames("t") == "New" })
	release()
	if <-late {
		t.Error("the late fetch changed the tab")
	}
	if got := rowNames("t"); got != "New" {
		t.Errorf("rows %s", got)
	}
	if u := TabDetail("t").SourceURLs; len(u) != 1 || !strings.HasSuffix(u[0], "/new") {
		t.Errorf("sources %q", u)
	}
}

// Nor does it bring anything back into a tab that was deleted, or emptied by
// removing its sources.
func TestALateFetchDoesNotFillATabThatIsGone(t *testing.T) {
	for _, what := range []string{"deleted", "sources removed"} {
		t.Run(what, func(t *testing.T) {
			isolateTabs(t, Tab{ID: "t", Name: "T", Closable: true, SourceLoaded: true})
			s := newListServer(t)
			s.set("/a", link1("192.0.2.1", "A"))
			release := s.holdBack("/a")
			setSources("t", s.URL+"/a")
			late := make(chan bool)
			go func() { late <- fetchTab("t", fetchAsked) }()
			waitFor(t, "the fetch", s.wasAsked("/a"))
			if what == "deleted" {
				DeleteTab("t")
			} else {
				SetTabSettings("t", TabSettingsReq{})
			}
			release()
			if <-late {
				t.Error("the late fetch changed the tab")
			}
			if n := tabRows("t"); n != 0 {
				t.Errorf("%d rows in memory", n)
			}
			if n, _ := store.tabCount("t"); n != 0 {
				t.Errorf("%d rows in the database", n)
			}
			expireTabDelete() // stop the minute of the Undo
		})
	}
}

// A refresh by the clock waits for none and breaks none: with one under way it
// is not made.
func TestAScheduledRefreshDoesNotReplaceOneUnderWay(t *testing.T) {
	isolateTabs(t, Tab{ID: "t", Name: "T", Closable: true})
	s := newListServer(t)
	s.set("/a", link1("192.0.2.1", "A"))
	release := s.holdBack("/a")
	setSources("t", s.URL+"/a")
	asked := make(chan bool)
	go func() { asked <- fetchTab("t", fetchAsked) }()
	waitFor(t, "the fetch", s.wasAsked("/a"))
	if fetchTab("t", fetchScheduled) {
		t.Error("the scheduled refresh took over")
	}
	release()
	if !<-asked {
		t.Error("the refresh the user asked for was dropped")
	}
	if got := rowNames("t"); got != "A" {
		t.Errorf("rows %s", got)
	}
}

// A result that comes just before the list is numbered again is stored with its
// own configuration: it was stored by number, and landed on another.
func TestAResultIsStoredWithItsConfiguration(t *testing.T) {
	isolateTabs(t, Tab{ID: "t", Name: "T", Closable: true})
	Paste("t", configLines("A", "B", "C"))
	state.mu.Lock()
	state.activeTab = "t"
	b := state.tabEntries["t"][1]
	state.mu.Unlock()
	b.mu.Lock()
	b.PingStatus, b.Delay = StatusOK, 42
	b.mu.Unlock()
	recordResult("t", b, testPing, true)
	MoveEntries("t", []int{2}, MoveToStart, false) // C A B
	stored := func() string {
		rows, err := store.allEntriesOrdered("t")
		if err != nil {
			return err.Error()
		}
		var out []string
		for _, e := range rows {
			out = append(out, fmt.Sprintf("%s:%d", e.Name, e.Delay))
		}
		return strings.Join(out, " ")
	}
	store.flushResults()
	waitFor(t, "the new order on disk", func() bool { return stored() == "C:-1 A:-1 B:42" })
	time.Sleep(20 * time.Millisecond)
	store.flushResults()
	if got := stored(); got != "C:-1 A:-1 B:42" {
		t.Errorf("stored %s", got)
	}

	// A rename of a row the table has an old number for goes to that row.
	_, rawB := rawOf("t", "B")
	if !RenameEntry(1, rawB, "B2") {
		t.Fatal("not renamed")
	}
	if got := stored(); got != "C:-1 A:-1 B2:42" {
		t.Errorf("after the rename: %s", got)
	}
}

// A test cut off by the end of the program is not one under way at the next
// start.
func TestARowIsNotLoadedAsBeingTested(t *testing.T) {
	isolateTabs(t, Tab{ID: "t", Name: "T", Closable: true})
	e := newEntry(strings.TrimSpace(link1("192.0.2.1", "A")))
	e.PingStatus, e.SpeedStatus = StatusTestingPing, StatusTestingSpeed
	if err := store.rewriteTabAtomic("t", []*ConfigEntry{e}); err != nil {
		t.Fatal(err)
	}
	rows, err := store.allEntriesOrdered("t")
	if err != nil || len(rows) != 1 {
		t.Fatal(err, len(rows))
	}
	if rows[0].PingStatus != StatusPending || rows[0].SpeedStatus != StatusPending {
		t.Errorf("loaded as %s / %s", rows[0].PingStatus, rows[0].SpeedStatus)
	}
}

// Another server put in place of one takes none of its results: the address the
// old one came out of was left on the row.
func TestAnotherServerInTheFormStartsUntested(t *testing.T) {
	isolateTabs(t, Tab{ID: "t", Name: "T", Closable: true})
	Paste("t", link1("192.0.2.1", "A"))
	idx, raw := rawOf("t", "A")
	e, _ := memEntry("t", idx)
	e.mu.Lock()
	e.PingStatus, e.Delay, e.ExitStatus, e.ExitIP = StatusOK, 42, StatusOK, "198.51.100.7"
	e.mu.Unlock()
	f := ParseConfigToForm(raw).Form
	f.Address = "192.0.2.2"
	if why := UpdateConfig("t", idx, raw, f); why != "" {
		t.Fatal(why)
	}
	r := e.snap()
	if r.Delay != -1 || r.PingStatus != StatusPending || r.ExitIP != "" || r.ExitStatus != "" {
		t.Errorf("left on the row: ping %s %d, exit %s %s", r.PingStatus, r.Delay, r.ExitStatus, r.ExitIP)
	}
}

func TestATextIsNotCutInsideACharacter(t *testing.T) {
	if got := cutText("абв", 3); got != "а" {
		t.Errorf("%q", got)
	}
	if got := cutText("ab", 40); got != "ab" {
		t.Errorf("%q", got)
	}
}

// Two tabs made at the same moment are two tabs: they got one number, and with
// it one ID, and shared their configurations.
func TestTabsMadeAtOnceAreDifferent(t *testing.T) {
	isolateTabs(t)
	var wg sync.WaitGroup
	for range 20 {
		wg.Go(func() { CreateTab() })
	}
	wg.Wait()
	ids, names := map[string]bool{}, map[string]bool{}
	for _, tab := range Tabs() {
		ids[tab.ID], names[tab.Name] = true, true
	}
	if len(ids) != 21 || len(names) != 21 {
		t.Errorf("%d IDs and %d names for 21 tabs", len(ids), len(names))
	}
}

func TestATabThatIsGoneIsNotSwitchedTo(t *testing.T) {
	isolateTabs(t, Tab{ID: "t", Name: "T", Closable: true})
	SwitchTab("t")
	SwitchTab("gone")
	if got := ActiveTab(); got != "t" {
		t.Errorf("the active tab is %q", got)
	}
}

// A file saved by Notepad starts with a byte-order mark, and the first link of
// such a list was lost. One saved as the subscription came, in base64, gave
// nothing at all.
func TestFilesWithAMarkAndInBase64(t *testing.T) {
	list := link1("192.0.2.1", "A") + link1("192.0.2.2", "B")
	for name, body := range map[string]string{
		"plain":            list,
		"with a mark":      "\ufeff" + list,
		"in base64":        base64.StdEncoding.EncodeToString([]byte(list)),
		"base64 in a mark": "\ufeff" + base64.RawURLEncoding.EncodeToString([]byte(list)) + "\r\n",
	} {
		path := filepath.Join(t.TempDir(), "list.txt")
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		entries, err := parseConfigFile(path)
		if err != nil || len(entries) != 2 || entries[0].Name != "A" {
			t.Errorf("%s: %d configurations, %v", name, len(entries), err)
		}
	}
}

// What a source answers in any of its forms gives the same links.
func TestASourcesAnswerInEveryForm(t *testing.T) {
	list := link1("192.0.2.1", "A") + link1("192.0.2.2", "B")
	clash := "proxies:\n  - {name: A, type: trojan, server: 192.0.2.1, port: 443, password: p}\n" +
		"  - {name: B, type: trojan, server: 192.0.2.2, port: 443, password: p}\n"
	s := newListServer(t)
	for path, body := range map[string]string{
		"/plain": "# a list\n" + list, "/base64": base64.StdEncoding.EncodeToString([]byte(list)),
		"/mark": "\ufeff" + list, "/clash": clash, "/clash64": base64.StdEncoding.EncodeToString([]byte(clash)),
	} {
		s.set(path, body)
		links, _, err := fetchURLMeta(s.URL + path)
		if err != nil || len(links) != 2 {
			t.Errorf("%s: %d links, %v", path, len(links), err)
		}
	}
}

// A list that comes slowly is read to its end; a source that goes silent is
// given up, and says so in the words the window translates.
func TestASlowSourceIsReadAndASilentOneIsNot(t *testing.T) {
	was := sourceSilence
	sourceSilence = 300 * time.Millisecond
	defer func() { sourceSilence = was }()
	silent := make(chan struct{})
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		for i := range 6 {
			fmt.Fprint(w, link1(fmt.Sprintf("192.0.2.%d", i+1), "S"))
			w.(http.Flusher).Flush()
			if r.URL.Path == "/silent" {
				<-silent
				return
			}
			time.Sleep(100 * time.Millisecond)
		}
	}))
	defer s.Close()
	defer close(silent)
	if links, _, err := fetchURLMeta(s.URL + "/slow"); err != nil || len(links) != 6 {
		t.Errorf("slow: %d links, %v", len(links), err)
	}
	if _, _, err := fetchURLMeta(s.URL + "/silent"); err == nil || fetchErrText(err) != "context deadline exceeded" {
		t.Errorf("silent: %v", err)
	}
}

// The file itself is asked of GitHub: inside its usual answer a file over 1 MB
// is an empty one.
func TestAGitHubImportAsksForTheFile(t *testing.T) {
	was := githubAPI
	defer func() { githubAPI = was }()
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer token" || r.URL.Path != "/repos/me/repo/contents/list.txt" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		if r.Header.Get("Accept") != "application/vnd.github.raw+json" {
			fmt.Fprint(w, `{"size":2000000,"content":"","encoding":"none"}`)
			return
		}
		fmt.Fprint(w, link1("192.0.2.1", "A"))
	}))
	defer s.Close()
	githubAPI = s.URL
	if links, err := fetchGitHubPATContent("me", "repo", "/list.txt", "token"); err != nil || len(links) != 1 {
		t.Errorf("%d links, %v", len(links), err)
	}
	if _, err := fetchGitHubPATContent("me", "repo", "other.txt", "token"); err == nil || err.Error() != "GitHub API: 404 Not Found" {
		t.Errorf("a file that is not there: %v", err)
	}
}
