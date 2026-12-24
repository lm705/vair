package core

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func tabRows(tabID string) int {
	state.mu.RLock()
	defer state.mu.RUnlock()
	return len(state.tabEntries[tabID])
}

// waitFor polls until cond holds; the fetch a settings change starts runs on
// its own goroutine.
func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	for i := 0; i < 100; i++ {
		if cond() {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", what)
}

// The GitHub switch turned on and off with nothing filled in is not a change of
// sources. It was, and on a tab of its own configurations it emptied the tab.
func TestTheGitHubSwitchAloneKeepsOwnConfigs(t *testing.T) {
	const tab = "src-gh"
	withScratchTab(t, tab)
	PasteChunk(tab, configLines("AAA", "BBB", "CCC"))
	SetTabSettings(tab, TabSettingsReq{GitHubEnabled: true})
	SetTabSettings(tab, TabSettingsReq{})
	time.Sleep(100 * time.Millisecond)
	if n := tabRows(tab); n != 3 {
		t.Errorf("%d rows left of 3", n)
	}
}

// A link typed and erased again — it never loaded — leaves the tab's own rows.
// It is said to be no link, too, instead of "unsupported protocol scheme".
func TestALinkTypedAndErasedKeepsOwnConfigs(t *testing.T) {
	const tab = "src-typed"
	withScratchTab(t, tab)
	PasteChunk(tab, configLines("AAA", "BBB", "CCC"))
	SetTabSettings(tab, TabSettingsReq{URLs: []string{"x"}})
	waitFor(t, "the fetch of x", func() bool {
		s := TabDetail(tab).Subs
		return len(s) == 1 && s[0].Error != ""
	})
	if e := TabDetail(tab).Subs[0].Error; e != errNotALink {
		t.Errorf("error %q", e)
	}
	SetTabSettings(tab, TabSettingsReq{})
	if n := tabRows(tab); n != 3 {
		t.Errorf("%d rows left of 3", n)
	}
}

// A tab whose rows came from its sources is still cleared when they are all
// removed — the rows were theirs.
func TestRemovingTheSourcesOfALoadedTabClearsIt(t *testing.T) {
	const tab = "src-loaded"
	withScratchTab(t, tab)
	PasteChunk(tab, configLines("AAA", "BBB"))
	state.mu.Lock()
	state.tabs[1].SourceURLs = []string{"https://example.invalid/sub"}
	state.tabs[1].SourceLoaded = true
	state.mu.Unlock()
	SetTabSettings(tab, TabSettingsReq{})
	if n := tabRows(tab); n != 0 {
		t.Errorf("%d rows left after removing the source", n)
	}
	if TabDetail(tab).SourceLoaded {
		t.Error("the tab still counts as loaded from sources")
	}
}

// The same link twice is one source.
func TestASourceLinkIsKeptOnce(t *testing.T) {
	const tab = "src-dup"
	withScratchTab(t, tab)
	SetTabSettings(tab, TabSettingsReq{URLs: []string{"x", " x ", "y"}})
	if got := TabDetail(tab).SourceURLs; len(got) != 2 {
		t.Errorf("sources %q", got)
	}
}

// A file that is not there is named with the reason, and the tab keeps its own
// rows.
func TestAMissingFileSourceSaysWhy(t *testing.T) {
	const tab = "src-file"
	withScratchTab(t, tab)
	PasteChunk(tab, configLines("AAA"))
	missing := filepath.Join(t.TempDir(), "gone.txt")
	SetTabSettings(tab, TabSettingsReq{Files: []TabFile{{Path: missing}}})
	waitFor(t, "the file error", func() bool {
		f := TabDetail(tab).SourceFiles
		return len(f) == 1 && f[0].Error != ""
	})
	if e := TabDetail(tab).SourceFiles[0].Error; e != "file not found" {
		t.Errorf("error %q", e)
	}
	if n := tabRows(tab); n != 1 {
		t.Errorf("%d rows left of 1", n)
	}
	// A file that is there clears it.
	if err := os.WriteFile(missing, []byte(configLines("FILE")), 0o600); err != nil {
		t.Fatal(err)
	}
	Reload(tab)
	waitFor(t, "the file to load", func() bool {
		f := TabDetail(tab).SourceFiles
		return len(f) == 1 && f[0].Error == "" && tabRows(tab) == 1
	})
}

// The GitHub token stays in the program: the tab as the interface gets it says
// only that one is stored, and a save without one keeps it.
func TestTheGitHubTokenStaysInTheProgram(t *testing.T) {
	const tab = "src-pat"
	withScratchTab(t, tab)
	const secret = "ghp_secretsecretsecret"
	SetTabSettings(tab, TabSettingsReq{GitHubOwner: "o", GitHubRepo: "r", GitHubFile: "f", GitHubPAT: secret})
	b, err := json.Marshal(TabDetail(tab))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(b), secret) || !strings.Contains(string(b), `"github_pat_set":true`) {
		t.Errorf("the tab as sent: %s", b)
	}
	SetTabSettings(tab, TabSettingsReq{GitHubOwner: "o", GitHubRepo: "r", GitHubFile: "f"})
	if TabDetail(tab).GitHubPAT != secret {
		t.Error("a save without the token lost it")
	}
	SetTabSettings(tab, TabSettingsReq{GitHubOwner: "o", GitHubRepo: "r", GitHubFile: "f", GitHubPATClear: true})
	if TabDetail(tab).GitHubPAT != "" {
		t.Error("the token was not removed")
	}
}

func TestTheGitHubAddressIsEscaped(t *testing.T) {
	got := githubContentsURL("me", "repo", "dir/my list #2?.txt")
	want := "https://api.github.com/repos/me/repo/contents/dir/my%20list%20%232%3F.txt"
	if got != want {
		t.Errorf("got  %s\nwant %s", got, want)
	}
}

// Type, Transport and Security match whole values: "ss" hid VLESS and VMess.
func TestExcludeMatchesShortCodesWhole(t *testing.T) {
	cases := []struct {
		kind, net, sec string
		rule           string
		hide           bool
	}{
		{"vless", "tcp", "none", "type:ss", false},
		{"vmess", "ws", "tls", "type:ss", false},
		{"ss", "tcp", "none", "type:ss", true},
		{"vless", "httpupgrade", "tls", "transport:http", false},
		{"vless", "http", "tls", "transport:http", true},
		{"vless", "tcp", "reality", "security:tls", false},
		{"vless", "tcp", "TLS", "security:tls", true},
	}
	for _, c := range cases {
		if got := shouldSkip("Some node", c.kind, "example.com", c.net, c.sec, []string{c.rule}); got != c.hide {
			t.Errorf("%s on %s/%s/%s: hidden %v, want %v", c.rule, c.kind, c.net, c.sec, got, c.hide)
		}
	}
	// Name and Host still match a part of the text.
	if !shouldSkip("Germany 1", "vless", "de.example.com", "tcp", "none", []string{"name:germ"}) ||
		!shouldSkip("x", "vless", "de.example.com", "tcp", "none", []string{"host:example"}) {
		t.Error("name/host no longer match a part of the text")
	}
}
