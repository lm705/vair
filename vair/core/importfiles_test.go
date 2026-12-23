package core

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

// A dropped file is routed by CONTENT: an all-links file becomes tab sources,
// anything else is imported as configs.
func TestBareLinkLines(t *testing.T) {
	cases := []struct {
		name string
		body string
		want []string
	}{
		{"single link", "https://example.com/sub", []string{"https://example.com/sub"}},
		{"several links + blank lines", "https://a.com/x\n\nhttps://b.com/y\n",
			[]string{"https://a.com/x", "https://b.com/y"}},
		{"comments are ignored", "# my list\nhttps://a.com/x\n// note\nhttps://b.com/y",
			[]string{"https://a.com/x", "https://b.com/y"}},
		{"duplicates collapse", "https://a.com/x\nhttps://a.com/x", []string{"https://a.com/x"}},
		{"CRLF", "https://a.com/x\r\nhttps://b.com/y\r\n", []string{"https://a.com/x", "https://b.com/y"}},
		// Not pure link lists → configs.
		{"configs", "vless://" + uuid + "@example.com:443?type=tcp#a", nil},
		{"mixed content", "https://a.com/x\nvless://" + uuid + "@example.com:443", nil},
		{"empty", "", nil},
		{"plain text", "hello world", nil},
	}
	for _, c := range cases {
		got := bareLinkLines(c.body)
		if len(got) != len(c.want) {
			t.Errorf("%s: got %v, want %v", c.name, got, c.want)
			continue
		}
		for i := range got {
			if got[i] != c.want[i] {
				t.Errorf("%s: got %v, want %v", c.name, got, c.want)
				break
			}
		}
	}
}

func TestReadImportFile(t *testing.T) {
	dir := t.TempDir()

	ok := filepath.Join(dir, "configs.txt")
	os.WriteFile(ok, []byte("vless://x\nvless://y\n"), 0o644) //nolint:errcheck
	if body, err := readImportFile(ok); err != nil || !strings.Contains(body, "vless://y") {
		t.Fatalf("text file: body=%q err=%v", body, err)
	}

	// A directory is not importable.
	if _, err := readImportFile(dir); err == nil {
		t.Errorf("a directory must be rejected")
	}
	// Neither is a binary blob (NUL byte in the head).
	bin := filepath.Join(dir, "blob.bin")
	os.WriteFile(bin, []byte{0x1f, 0x8b, 0x00, 0x01, 0x02}, 0o644) //nolint:errcheck
	if _, err := readImportFile(bin); err == nil {
		t.Errorf("a binary file must be rejected")
	}
	// Missing file.
	if _, err := readImportFile(filepath.Join(dir, "nope.txt")); err == nil {
		t.Errorf("a missing file must error")
	}
}

func TestDropSummary(t *testing.T) {
	cases := []struct {
		files, added, seen, skipped int
		want                        string
	}{
		{2, 0, 0, 0, "files: 2"},
		{0, 2, 3, 0, "sources: 2/3"},
		{1, 1, 1, 2, "files: 1, sources: 1/1, skipped: 2"},
		{0, 0, 0, 0, "nothing to import"},
	}
	for _, c := range cases {
		if got := dropSummary(c.files, c.added, c.seen, c.skipped); got != c.want {
			t.Errorf("dropSummary(%d,%d,%d,%d) = %q, want %q",
				c.files, c.added, c.seen, c.skipped, got, c.want)
		}
	}
}

// A dropped config file is registered as a tab SOURCE FILE (so it survives a
// refresh) and re-adding the same path is a no-op.
func TestAddTabSourcesNoFetch(t *testing.T) {
	state.mu.Lock()
	saved := append([]Tab(nil), state.tabs...)
	state.tabs = []Tab{{ID: "main", IsMain: true}, {ID: "t1", Name: "Tab 1"}}
	state.mu.Unlock()
	defer func() { state.mu.Lock(); state.tabs = saved; state.mu.Unlock() }()

	urls := []string{"https://a.com/sub", "https://b.com/sub"}
	files := []TabFile{{Name: "vless.txt", Path: `C:\tmp\vless.txt`}}

	au, af, ok := addTabSourcesNoFetch("t1", urls, files)
	if !ok || au != 2 || af != 1 {
		t.Fatalf("first add: ok=%v urls=%d files=%d", ok, au, af)
	}
	if d := TabDetail("t1"); len(d.SourceURLs) != 2 || len(d.SourceFiles) != 1 {
		t.Fatalf("the tab has: %v / %v", d.SourceURLs, d.SourceFiles)
	}
	// Re-adding the same sources adds nothing.
	au, af, ok = addTabSourcesNoFetch("t1", urls, files)
	if !ok || au != 0 || af != 0 {
		t.Fatalf("duplicate add: ok=%v urls=%d files=%d", ok, au, af)
	}
	// The Sources tab never takes user sources.
	if _, _, ok = addTabSourcesNoFetch("main", urls, files); ok {
		t.Errorf("main must be rejected")
	}
}

const uuid = "b1a0ca85-1e1c-4b7a-9c3e-2f5d6a7b8c9d"

type lastEvent struct {
	name string
	data SSEEvent
}

func (l *lastEvent) Emit(name string, data any) {
	l.name = name
	l.data, _ = data.(SSEEvent)
}

// The interface phrases the result itself, from these fields.
func TestReportDropSendsNumbers(t *testing.T) {
	old, got := Events, &lastEvent{}
	Events = got
	defer func() { Events = old }()
	reportDrop("t1", 1, 2, 3, 4)
	want := map[string]any{"files": 1, "sources": 2, "seen": 3, "skipped": 4}
	if got.name != "dropped" || got.data.Tab != "t1" || !reflect.DeepEqual(got.data.Payload, want) {
		t.Errorf("got %s %+v, want dropped %v on t1", got.name, got.data, want)
	}
}
