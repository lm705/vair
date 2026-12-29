package lists

import (
	"testing"

	"vair/internal/subscription"
)

func TestWhatAListIsCalled(t *testing.T) {
	const raw = "https://raw.githubusercontent.com/someone/lists/"
	for address, want := range map[string]string{
		raw + "refs/heads/main/BLACK_VLESS_RUS.txt":                 "BLACK_VLESS_RUS",
		raw + "main/sub/My%20servers.v2.txt":                        "My servers.v2",
		raw + "main/sub":                                            "sub",
		raw + "main/.txt":                                           ".txt",
		raw + "main":                                                "raw.githubusercontent.com",
		raw + "main/a.txt#Mine":                                     "Mine",
		"https://github.com/someone/lists/raw/main/b.yaml":          "b",
		"https://gist.githubusercontent.com/someone/0a1b/raw/c.txt": "c",
		"https://gist.githubusercontent.com/someone/0a1b/raw/0123456789abcdef0123456789abcdef01234567": "gist.githubusercontent.com",
		// The key of the user is not shown.
		"https://panel.example.com/sub/key/key.txt": "panel.example.com",
		"https://panel.example.com":                 "panel.example.com",
	} {
		if got := (List{Sources: []Source{{Address: address}, {Address: "https://second.example.com"}}}).Title(); got != want {
			t.Errorf("%s: %q", address, got)
		}
	}
	l := List{Sources: []Source{{Address: raw + "main/a.txt#Mine", About: subscription.Meta{Title: "Its own"}}}}
	if l.Title() != "Its own" {
		t.Error(l.Title())
	}
	if l.Name = "The user's"; l.Title() != "The user's" {
		t.Error(l.Title())
	}
}

func TestTheOrderIsKept(t *testing.T) {
	dir := t.TempDir()
	must(t, open(t, dir).SetOrder("name"))
	if got := open(t, dir).Order(); got != "name" {
		t.Errorf("%q", got)
	}
}
