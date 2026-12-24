package core

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Rule-sets and blocklists are REWRITTEN by the refresher, so they must resolve
// against the writable ruleSetDir once the shell sets one. On Linux the engines
// come from a root-owned package directory; if these paths kept following binDir
// the refresher would fail on every write — silently, because
// singboxCountryRuleSets skips rule-set files that aren't there by design.
func TestRuleSetPathsFollowRuleSetDir(t *testing.T) {
	savedBin, savedRS := binDir, ruleSetDir
	t.Cleanup(func() { binDir, ruleSetDir = savedBin, savedRS })

	binDir = filepath.Join("readonly", "package", "bin")
	ruleSetDir = filepath.Join("writable", "rulesets")

	if got := ruRuleSetLocalPath("geoip-ru.srs"); !strings.HasPrefix(got, ruleSetDir) {
		t.Errorf("ruRuleSetLocalPath = %q, want it under ruleSetDir %q", got, ruleSetDir)
	}
	if got := customBlocklistPathFor("https://example.com/list.txt"); !strings.HasPrefix(got, ruleSetDir) {
		t.Errorf("customBlocklistPathFor = %q, want it under ruleSetDir %q", got, ruleSetDir)
	}
}

// With no dedicated rule-set dir set — Windows, where both are the same folder,
// and the existing tests, which only assign binDir — the paths must keep
// resolving exactly as before. This is what makes the split a no-op on Windows.
func TestRuleSetPathsFallBackToBinDir(t *testing.T) {
	savedBin, savedRS := binDir, ruleSetDir
	t.Cleanup(func() { binDir, ruleSetDir = savedBin, savedRS })

	binDir = filepath.Join("some", "bin")
	ruleSetDir = ""

	if got, want := ruRuleSetLocalPath("gfw.txt"), filepath.Join(binDir, "gfw.txt"); got != want {
		t.Errorf("ruRuleSetLocalPath = %q, want %q", got, want)
	}
	if got := customBlocklistPathFor("https://example.com/list.txt"); !strings.HasPrefix(got, binDir) {
		t.Errorf("customBlocklistPathFor = %q, want it under binDir %q", got, binDir)
	}
}

// The same URL must always map to the same cache file, and two different URLs
// must never collide — the hash is what keeps multiple "through VPN (URL)"
// sources from overwriting each other.
func TestCustomBlocklistPathIsStableAndDistinct(t *testing.T) {
	savedRS := ruleSetDir
	t.Cleanup(func() { ruleSetDir = savedRS })
	ruleSetDir = "rs"

	a1 := customBlocklistPathFor("https://example.com/a.txt")
	a2 := customBlocklistPathFor("  https://example.com/a.txt  ") // surrounding space is trimmed
	b := customBlocklistPathFor("https://example.com/b.txt")

	if a1 != a2 {
		t.Errorf("same URL gave two paths: %q vs %q", a1, a2)
	}
	if a1 == b {
		t.Errorf("different URLs collided on %q", a1)
	}
}

// A list that could not be had directly is asked for again as soon as there is a
// tunnel. The attempt that failed used to rule out any other for half an hour,
// through the tunnel too.
func TestAListIsAskedForAgainThroughTheTunnel(t *testing.T) {
	was := ruleSetDir
	ruleSetDir = t.TempDir()
	defer func() { ruleSetDir = was }()
	answer := func(w http.ResponseWriter) { w.WriteHeader(http.StatusForbidden) }
	asked := 0
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { asked++; answer(w) }))
	defer s.Close()
	url := s.URL + "/list.txt"
	path := customBlocklistPathFor(url)
	forget := func() {
		ruRefreshMu.Lock()
		delete(ruLastTry, filepath.Base(path))
		delete(ruLastTry, tunnelled+filepath.Base(path))
		ruRefreshMu.Unlock()
	}
	defer forget()
	waiting := func() bool {
		deferredMu.Lock()
		defer deferredMu.Unlock()
		return deferredLists[path] != ""
	}
	defer func() { deferredMu.Lock(); delete(deferredLists, path); deferredMu.Unlock() }()

	refreshCustomBlocklists([]string{url})
	refreshCustomBlocklists([]string{url})
	if asked != 1 || !waiting() {
		t.Fatalf("directly: asked %d times, waits for a tunnel: %v", asked, waiting())
	}

	cm := state.conn
	cm.mu.Lock()
	cm.state = ConnState{Status: ConnConnected, Mode: ModeTUN}
	cm.mu.Unlock()
	defer func() { cm.mu.Lock(); cm.state = ConnState{Status: ConnIdle}; cm.mu.Unlock() }()
	answer = func(w http.ResponseWriter) { fmt.Fprintln(w, "example.com") }
	refreshCustomBlocklists([]string{url})
	if data, _ := os.ReadFile(path); asked != 2 || string(data) != "example.com\n" {
		t.Fatalf("through the tunnel: asked %d times, the list is %q", asked, data)
	}

	// The sign-in page of a Wi-Fi network does not take its place.
	old := time.Now().Add(-2 * ruRuleSetMaxAge)
	if err := os.Chtimes(path, old, old); err != nil {
		t.Fatal(err)
	}
	forget()
	answer = func(w http.ResponseWriter) { fmt.Fprintln(w, "<!DOCTYPE html><title>Sign in</title>") }
	refreshCustomBlocklists([]string{url})
	if data, _ := os.ReadFile(path); asked != 3 || string(data) != "example.com\n" {
		t.Errorf("after a web page: asked %d times, the list is %q", asked, data)
	}
}

func TestOnlyAListTakesAListsPlace(t *testing.T) {
	for _, c := range []struct {
		file, data string
		ok         bool
	}{
		{"a.txt", "example.com\n", true}, {"a.txt", "# <a list>\nexample.com", true},
		{"a.txt", "", false}, {"a.txt", " \r\n<html>", false},
		{"a.srs", "SRS\x03\x78", true}, {"a.srs", "404: Not Found", false}, {"a.dat", "\x0a\x12", true},
	} {
		if err := checkList(c.file, []byte(c.data)); (err == nil) != c.ok {
			t.Errorf("%s %q: %v", c.file, c.data, err)
		}
	}
}

// The rows "unlock:" shows change with the checks' answers.
func TestTheUnlockFilterFollowsTheChecks(t *testing.T) {
	const tab = "unlock-filter"
	withScratchTab(t, tab)
	PasteChunk(tab, configLines("A", "B"))
	q := windowQuery{filter: "unlock:chatgpt"}
	if n := len(memOrder(tab, q, nil)); n != 0 {
		t.Fatalf("%d rows before any check", n)
	}
	_, raw := rawOf(tab, "B")
	rememberUnlock(raw, "chatgpt", unlockOpen)
	if ord := memOrder(tab, q, nil); len(ord) != 1 || ord[0].Name != "B" {
		t.Errorf("%d rows after B's answer", len(ord))
	}
}
