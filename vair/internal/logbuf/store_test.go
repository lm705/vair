package logbuf

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func newStore(t *testing.T, size, important int) *Store {
	t.Helper()
	l := New(size, important)
	t.Cleanup(l.StopFile)
	return l
}

func pushLine(l *Store, lvl, src, msg string) {
	l.mu.Lock()
	l.push(Line{T: time.Now().UnixMilli(), Lvl: lvl, Src: src, Msg: msg})
	l.mu.Unlock()
}

// The point of the second ring: a flood of engine [Info] narration must not
// evict an error that happened before it. The main ring holds `cap` lines, so
// pushing well past that drops the error there — but the important ring only
// ever receives important lines, so it survives.
func TestImportantRingSurvivesFlood(t *testing.T) {
	l := newStore(t, 50, 20)
	pushLine(l, "error", "xray", "boom: config rejected")
	for i := 0; i < 500; i++ {
		pushLine(l, "info", "xray", "accepted tcp:example.com:443")
	}

	main := l.Snapshot()
	for _, ln := range main {
		if strings.HasPrefix(ln.Msg, "boom:") {
			t.Fatalf("main ring unexpectedly still holds the error after a 500-line flood")
		}
	}
	imp := l.Important()
	if len(imp) != 1 || !strings.HasPrefix(imp[0].Msg, "boom:") {
		t.Fatalf("important ring = %+v, want the single error line", imp)
	}
}

// The important ring is capped too — it must not grow without bound when the
// important lines themselves are the flood.
func TestImportantRingCapped(t *testing.T) {
	l := newStore(t, 50, 20)
	for i := 0; i < 300; i++ {
		pushLine(l, "warn", "vair", "warn line")
	}
	if got := len(l.Important()); got > 20 {
		t.Fatalf("important ring returned %d lines, cap is 20", got)
	}
}

func TestIsImportant(t *testing.T) {
	cases := []struct {
		ln   Line
		want bool
	}{
		{Line{Lvl: "error", Src: "xray"}, true},
		{Line{Lvl: "warn", Src: "singbox"}, true},
		{Line{Lvl: "info", Src: "vair"}, true},  // Vair's own narration
		{Line{Lvl: "info", Src: "test"}, true},  // ping/speed results
		{Line{Lvl: "info", Src: "xray"}, false}, // engine [Info] narration
		{Line{Lvl: "raw", Src: "xray"}, true},   // untagged access lines
	}
	for _, c := range cases {
		if got := isImportant(c.ln); got != c.want {
			t.Errorf("isImportant(%+v) = %v, want %v", c.ln, got, c.want)
		}
	}
}

// The file sink must actually land on disk and rotate at the size cap keeping
// exactly one old copy, so the feature can never fill the user's drive.
func TestFileSinkWritesAndRotates(t *testing.T) {
	// TempDir FIRST: t.Cleanup runs LIFO, so registering the temp dir before the
	// store guarantees the sink is closed before Windows tries to delete the file.
	dir := t.TempDir()
	l := newStore(t, 50, 20)
	path := filepath.Join(dir, "vair.log")

	l.mu.Lock()
	l.openFileLocked(path)
	l.mu.Unlock()
	if l.fw == nil {
		t.Fatal("openFileLocked did not open the sink")
	}

	pushLine(l, "warn", "vair", "hello from the sink")
	l.mu.Lock()
	l.fw.Flush()
	l.mu.Unlock()

	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read log file: %v", err)
	}
	if !strings.Contains(string(b), "[warn] vair: hello from the sink") {
		t.Fatalf("log file = %q, want the formatted line", b)
	}

	// Force a rotation without writing 5 MiB.
	l.mu.Lock()
	l.fBytes = fileMax
	l.push(Line{T: time.Now().UnixMilli(), Lvl: "warn", Src: "vair", Msg: "trips rotation"})
	l.fw.Flush()
	l.mu.Unlock()

	if _, err := os.Stat(path + ".1"); err != nil {
		t.Fatalf("rotation did not create %s.1: %v", path, err)
	}
	if l.fBytes >= fileMax {
		t.Fatalf("fBytes = %d after rotation, want a fresh small file", l.fBytes)
	}
}

// Turning the sink off must flush and close — a half-written buffer would lose
// exactly the lines the user turned logging on to capture.
func TestStopFileFlushes(t *testing.T) {
	// TempDir FIRST: t.Cleanup runs LIFO, so registering the temp dir before the
	// store guarantees the sink is closed before Windows tries to delete the file.
	dir := t.TempDir()
	l := newStore(t, 50, 20)
	path := filepath.Join(dir, "vair.log")

	l.mu.Lock()
	l.openFileLocked(path)
	l.mu.Unlock()
	pushLine(l, "error", "vair", "must survive the close")

	l.StopFile()
	if l.fw != nil || l.file != nil {
		t.Fatal("l.StopFile() left the sink open")
	}
	b, _ := os.ReadFile(path)
	if !strings.Contains(string(b), "must survive the close") {
		t.Fatalf("log file = %q, want the line flushed on close", b)
	}
}

// Clear empties BOTH rings — otherwise "clear" would leave the important
// lines on screen in important mode.
func TestClearDropsImportant(t *testing.T) {
	l := newStore(t, 50, 20)
	pushLine(l, "error", "vair", "before clear")
	l.Clear()
	if got := len(l.Important()); got != 0 {
		t.Fatalf("important ring has %d lines after clear, want 0", got)
	}
}

// The level word must be a word. "NOERROR" — the success code in every DNS
// answer sing-box narrates at debug — contains "ERROR", and the old substring
// test filed those answers as errors: past the rate gate, into the important
// ring, evicting the real ones.
func TestALevelWordIsAWordNotASubstring(t *testing.T) {
	for _, tc := range []struct {
		line, want string
	}{
		// The line that started this: a DNS answer, not an error.
		{"+0700 2026-08-16 19:31:28 DEBUG [321056518 0ms] dns: exchanged example.org NOERROR 171", "info"},
		// Real sing-box levels, both formats it prints.
		{"+0700 2026-08-16 18:52:00 ERROR [3086686233 8ms] connection: listen packet connection", "error"},
		{"FATAL[0000] start service: initialize DNS rule[0]", "error"},
		{"+0700 2026-08-16 14:02:32 WARN [1] inbound/tun[tun-in]: something", "warn"},
		{"+0700 2026-08-16 14:02:32 INFO [2] inbound/tun[tun-in]: inbound connection", "info"},
		// Coloured output: sing-box on Windows colours the level word even into
		// a pipe. The 'm' closing the SGR sequence is not a letter of the word.
		{"\x1b[31mERROR\x1b[0m[0000] real error, in colour", "error"},
		{"\x1b[33mWARN\x1b[0m[0000] real warning, in colour", "warn"},
		// xray's bracketed tags are untouched.
		{"2026/08/16 19:31:29 [Error] transport: broken pipe", "error"},
		{"2026/08/16 19:31:29 [Warning] core: xray received signal", "warn"},
		{"2026/08/16 19:31:29 [Info] proxy/vless/outbound: tunneling request", "info"},
		// A hostname is not a panic; a Go panic is.
		{"tunneling request to tcp:panic.com:443", "raw"},
		{"panic: runtime error: invalid memory address", "error"},
	} {
		if got := ParseLevel("singbox", tc.line); got != tc.want {
			t.Errorf("ParseLevel(%q) = %q, want %q", tc.line, got, tc.want)
		}
		wantGate := tc.want == "error" || tc.want == "warn"
		if got := IsErrWarn([]byte(tc.line)); got != wantGate {
			t.Errorf("IsErrWarn(%q) = %v, want %v", tc.line, got, wantGate)
		}
	}
}

// "warning" is the engines' word for it, and the panel's filter and colours
// know "warn": a line of Vair's own under the first was left out of "warn+".
func TestWarningsHaveOneLevel(t *testing.T) {
	l := newStore(t, 10, 10)
	l.Add("vair", "warning", "one")
	l.Add("vair", "warn", "two")
	for _, ln := range l.Snapshot() {
		if ln.Lvl != "warn" {
			t.Errorf("%q is on level %q", ln.Msg, ln.Lvl)
		}
	}
}

// A window joins the buffer it asked for with the lines sent live by their
// numbers, so a line has the same one in the buffer, among the important lines
// and in the batch, and a cleared log does not start counting again.
func TestLogLinesAreNumbered(t *testing.T) {
	l := New(100, 10)
	l.Add("xray", "info", "one")
	l.Add("vair", "info", "two")
	l.Clear()
	l.Add("xray", "error", "three")
	l.Add("xray", "info", "four")
	if len(l.lines) != 2 || l.lines[0].N != 3 || l.lines[1].N != 4 {
		t.Fatalf("lines after a clear: %+v, want numbers 3 and 4", l.lines)
	}
	if len(l.pending) != 2 || l.pending[0].N != 3 {
		t.Errorf("live batch: %+v, want it to start at 3", l.pending)
	}
	if n := len(l.important); n == 0 || l.important[n-1].N != 3 {
		t.Errorf("important lines: %+v, want 3 last", l.important)
	}
}

// The setting promises about 10 MiB at most. A previous file that cannot be
// replaced must not end that: the log starts over in place.
func TestRotationKeepsTheLimitWhenThePreviousFileStays(t *testing.T) {
	path := filepath.Join(t.TempDir(), "vair.log")
	// A directory that is not empty cannot be removed or renamed over, like a
	// file another program holds open on Windows.
	if err := os.MkdirAll(filepath.Join(path+".1", "x"), 0o700); err != nil {
		t.Fatal(err)
	}
	l := newStore(t, 50, 20)
	if !l.StartFile(path) {
		t.Fatal("the file was not opened")
	}
	pushLine(l, "warn", "vair", "before")
	l.mu.Lock()
	l.fBytes = fileMax
	l.mu.Unlock()
	pushLine(l, "warn", "vair", "trips the rotation")
	pushLine(l, "warn", "vair", "after")
	l.StopFile()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(b), "before") || !strings.Contains(string(b), "after") {
		t.Errorf("file = %q, want it started over", b)
	}
}

// Off and on again within one tick of the flusher must leave one of it running.
func TestTurningTheFileOffEndsItsTicker(t *testing.T) {
	path := filepath.Join(t.TempDir(), "vair.log")
	l := newStore(t, 50, 20)
	before := runtime.NumGoroutine()
	for i := 0; i < 20; i++ {
		l.StartFile(path)
		l.StopFile()
	}
	for end := time.Now().Add(time.Second); runtime.NumGoroutine() > before && time.Now().Before(end); {
		time.Sleep(5 * time.Millisecond)
	}
	if n := runtime.NumGoroutine(); n > before {
		t.Errorf("%d goroutines left behind", n-before)
	}
}

// The file is a record of the hosts visited: nobody else's to read, and gone
// with its previous one when it is removed.
func TestTheFileIsPrivateAndRemovable(t *testing.T) {
	path := filepath.Join(t.TempDir(), "vair.log")
	for _, p := range []string{path, path + ".1"} {
		if err := os.WriteFile(p, []byte("old\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	l := newStore(t, 50, 20)
	l.StartFile(path)
	if st, err := os.Stat(path); err != nil || runtime.GOOS != "windows" && st.Mode().Perm() != 0o600 {
		t.Errorf("stat = %v, %v, want mode 0600", st, err)
	}
	l.RemoveFile(path)
	for _, p := range []string{path, path + ".1"} {
		if _, err := os.Stat(p); !os.IsNotExist(err) {
			t.Errorf("%s is still there: %v", filepath.Base(p), err)
		}
	}
	pushLine(l, "warn", "vair", "after")
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Error("a line after the removal brought the file back")
	}
}
