package core

import (
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"vair/internal/subscription"
)

// A SOURCES list that already has configurations is not re-downloaded at
// launch, before any tunnel; the first session refreshes it.
func TestALaunchWithSourcesDoesNotGoOut(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.Write([]byte("vless://00000000-0000-0000-0000-000000000000@192.0.2.1:443#x\n"))
	}))
	defer srv.Close()

	oldDefs := sourceDefs
	settingsMu.Lock()
	oldEnabled := appSettings.SourcesEnabled
	appSettings.SourcesEnabled = true
	settingsMu.Unlock()
	t.Cleanup(func() {
		sourceDefs = oldDefs
		settingsMu.Lock()
		appSettings.SourcesEnabled = oldEnabled
		settingsMu.Unlock()
		sourcesDeferred.Store(false)
	})
	sourceDefs = []SourceDef{{srv.URL + "/list.txt", ""}}
	sourcesDeferred.Store(false)

	defer memSetup("main", []*ConfigEntry{entryOf(EntryData{Raw: "vless://00000000-0000-0000-0000-000000000000@192.0.2.2:443#kept"})})()
	refreshSourcesAtStart()
	time.Sleep(300 * time.Millisecond)
	if n := hits.Load(); n != 0 {
		t.Fatalf("the source was fetched %d time(s) at launch", n)
	}
	if !sourcesDeferred.Load() {
		t.Fatal("the refresh was not left for the first session")
	}
}

// eventLog records the events the core emits, for the tests below.
type eventLog struct {
	mu    sync.Mutex
	types []string
}

func (l *eventLog) Emit(ev string, _ any) {
	l.mu.Lock()
	l.types = append(l.types, ev)
	l.mu.Unlock()
}

func (l *eventLog) has(ev string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, t := range l.types {
		if t == ev {
			return true
		}
	}
	return false
}

// deferredRefreshSetup points SOURCES at a test server and puts one measured
// configuration on the tab; it returns the log of emitted events.
func deferredRefreshSetup(t *testing.T, h http.HandlerFunc) (*ConfigEntry, *eventLog) {
	t.Helper()
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	oldDefs, oldEvents := sourceDefs, Events
	settingsMu.Lock()
	oldEnabled := appSettings.SourcesEnabled
	appSettings.SourcesEnabled = true
	settingsMu.Unlock()
	log := &eventLog{}
	Events = log
	sourceDefs = []SourceDef{{srv.URL + "/list.txt", ""}}
	t.Cleanup(func() {
		sourceDefs, Events = oldDefs, oldEvents
		settingsMu.Lock()
		appSettings.SourcesEnabled = oldEnabled
		settingsMu.Unlock()
		sourcesDeferred.Store(false)
	})
	measured := entryOf(EntryData{
		Raw:         "vless://00000000-0000-0000-0000-000000000000@192.0.2.2:443?security=none#Finland - 1",
		Host:        "192.0.2.2",
		PingStatus:  StatusOK,
		Delay:       120,
		SpeedStatus: StatusOK,
		SpeedMBps:   7.5,
	})
	t.Cleanup(memSetup("main", []*ConfigEntry{measured}))
	return measured, log
}

// results is what a SOURCES row shows for its tests.
type results struct {
	Ping  Status
	Delay int64
	Speed Status
	MBps  float64
}

func mainEntry(t *testing.T, host string) results {
	t.Helper()
	state.mu.RLock()
	defer state.mu.RUnlock()
	for _, e := range state.tabEntries["main"] {
		e.mu.Lock()
		h, r := e.Host, results{e.PingStatus, e.Delay, e.SpeedStatus, e.SpeedMBps}
		e.mu.Unlock()
		if h == host {
			return r
		}
	}
	t.Fatalf("no entry for %s in SOURCES", host)
	return results{}
}

// The refresh that waited for the first session keeps what was measured: a
// configuration still in the list keeps its ping and speed, even renamed, and
// only a new one is untested. Connecting used to blank the whole tab.
func TestDeferredSourcesRefreshKeepsResults(t *testing.T) {
	deferredRefreshSetup(t, func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("vless://00000000-0000-0000-0000-000000000000@192.0.2.2:443?security=none#Finland - 2\n" +
			"vless://00000000-0000-0000-0000-000000000000@192.0.2.3:443?security=none#Germany - 1\n"))
	})
	refreshSourcesDeferred()

	kept := mainEntry(t, "192.0.2.2")
	if kept.Ping != StatusOK || kept.Delay != 120 || kept.Speed != StatusOK || kept.MBps != 7.5 {
		t.Fatalf("the measured configuration lost its results: %+v", kept)
	}
	if fresh := mainEntry(t, "192.0.2.3"); fresh.Ping != StatusPending || fresh.Speed != StatusPending {
		t.Fatalf("a new configuration came with results: %+v", fresh)
	}
}

// When the deferred refresh cannot fetch the list — the session's server does
// not reach GitHub — it says nothing and changes nothing, and leaves the
// refresh for the next session. It used to raise "Source unavailable" and
// clear every result on the tab.
func TestDeferredSourcesRefreshFailsQuietly(t *testing.T) {
	_, log := deferredRefreshSetup(t, func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "nope", http.StatusBadGateway)
	})
	refreshSourcesDeferred()

	if log.has("source_error") {
		t.Fatal("a failed refresh nobody asked for raised source_error")
	}
	if e := mainEntry(t, "192.0.2.2"); e.Ping != StatusOK || e.Delay != 120 || e.MBps != 7.5 {
		t.Fatalf("a failed refresh cleared the results: %+v", e)
	}
	if !sourcesDeferred.Load() {
		t.Fatal("the failed refresh was not left for the next session")
	}
}

// RELOAD is still a fresh start: when the list cannot be fetched, the results
// are cleared and the failure is reported.
func TestAskedSourcesRefreshFailureStillReports(t *testing.T) {
	_, log := deferredRefreshSetup(t, func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "nope", http.StatusBadGateway)
	})
	fetchAndInit()

	if !log.has("source_error") {
		t.Fatal("RELOAD failed without saying so")
	}
	if e := mainEntry(t, "192.0.2.2"); e.Ping != StatusPending {
		t.Fatalf("RELOAD kept the old results: %+v", e)
	}
}

// The program's own downloads do not follow a redirect out of encryption.
func TestOwnDownloadsStayEncrypted(t *testing.T) {
	front := httptest.NewTLSServer(http.RedirectHandler("http://192.0.2.1/", http.StatusFound))
	defer front.Close()
	c := ownHTTPClient(5 * time.Second)
	c.Transport = front.Client().Transport
	if _, err := c.Get(front.URL); err == nil || subscription.ErrText(err) != subscription.ErrPlainRedirect.Error() {
		t.Errorf("%v", err)
	}
}
