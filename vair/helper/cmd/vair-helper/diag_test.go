package main

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// A line that names another account never reaches the report; the caller's
// own name is written ‹you›; lines that name no one stay.
func TestDiagLogLeavesOtherAccountsOut(t *testing.T) {
	re := regexp.MustCompile(`user=(.*?) session=\d`)
	ids := func(l string) []string {
		var out []string
		for _, m := range re.FindAllStringSubmatch(l, -1) {
			out = append(out, m[1])
		}
		return out
	}
	me := `PC-ANNA\Anna Smith`
	lines := []string{
		"starting (protocol 8)",
		`client connected (pid=1 user=PC-ANNA\Anna Smith session=1 integrity=0x2000 admin=false)`,
		`client connected (pid=2 user=PC-ANNA\Boris session=2 integrity=0x2000 admin=false)`,
		`pid=2 user=PC-ANNA\Boris session=2 takes the tunnel over from pid=1 user=PC-ANNA\Anna Smith session=1`,
		"lease expired: tearing the tunnel down",
	}
	out, left := diagLog(lines, ids, me, func(l string) string { return strings.ReplaceAll(l, me, "‹you›") })
	if left != 2 || len(out) != 3 {
		t.Fatalf("left out %d, kept %q", left, out)
	}
	all := strings.Join(out, "\n")
	if strings.Contains(all, "Boris") || strings.Contains(all, "PC-ANNA") {
		t.Errorf("an account is still named: %q", all)
	}
	if !strings.Contains(out[1], "user=‹you› session=1") {
		t.Errorf("the caller's line: %q", out[1])
	}
}

// The end of the set-aside log comes first, then the current one; a file read
// from the middle loses its first, partial line.
func TestReadLogTail(t *testing.T) {
	dir := t.TempDir()
	old, cur := filepath.Join(dir, "helper.log.1"), filepath.Join(dir, "helper.log")
	var b strings.Builder
	for i := 0; b.Len() < diagLogBytes+1000; i++ {
		fmt.Fprintf(&b, "old line %06d\r\n", i)
	}
	os.WriteFile(old, []byte(b.String()), 0o600)
	os.WriteFile(cur, []byte("new line 1\nnew line 2\n"), 0o600)
	lines, err := readLogTail(old, cur, filepath.Join(dir, "missing"))
	if err != nil {
		t.Fatal(err)
	}
	if n := len(lines); n < 100 || lines[n-1] != "new line 2" || lines[n-2] != "new line 1" {
		t.Fatalf("got %d lines ending %q", n, lines[len(lines)-3:])
	}
	if !regexp.MustCompile(`^old line \d{6}$`).MatchString(lines[0]) {
		t.Errorf("first line is partial: %q", lines[0])
	}
	if _, err := readLogTail(filepath.Join(dir, "none")); err != nil {
		t.Errorf("a missing log is no error: %v", err)
	}
}

func TestLogRingKeepsTheEnd(t *testing.T) {
	r := &logRing{}
	for i := 0; i < logRingLines+5; i++ {
		fmt.Fprintf(r, "line %d\n", i)
	}
	r.Write([]byte("half "))
	r.Write([]byte("and half\n"))
	got := r.snapshot()
	if len(got) != logRingLines || got[len(got)-1] != "half and half" || got[0] != "line 6" {
		t.Fatalf("len %d first %q last %q", len(got), got[0], got[len(got)-1])
	}
}
