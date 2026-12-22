package shell

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The program a Run entry starts, read the way Windows reads the line.
func TestRunEntryExe(t *testing.T) {
	for in, want := range map[string]string{
		`"C:\Users\u\Desktop\Vair.exe" --autostart`: `C:\Users\u\Desktop\Vair.exe`,
		`"C:\Program Files\Vair\Vair.exe"`:          `C:\Program Files\Vair\Vair.exe`,
		`C:\Vair\Vair.exe --autostart`:              `C:\Vair\Vair.exe`,
		`  C:\Vair\Vair.exe  `:                      `C:\Vair\Vair.exe`,
		`"C:\unterminated\Vair.exe`:                 `C:\unterminated\Vair.exe`,
		``:                                          ``,
	} {
		if got := runEntryExe(in); got != want {
			t.Errorf("runEntryExe(%q) = %q, want %q", in, got, want)
		}
	}
}

// Switched off, the entry is removed only when it would start this program —
// this exe however the path is spelled — and left alone when it starts
// something that is not a Vair 2 (a file with no version resource stands in
// for Vair 1.x here) or nothing at all.
func TestOnlyAnEntryForThisProgramIsClaimed(t *testing.T) {
	self, err := os.Executable()
	if err != nil {
		t.Skip(err)
	}
	if !startsThisProgram(self) || !startsThisProgram(strings.ToUpper(self)) {
		t.Error("this exe was not recognised")
	}
	plain := filepath.Join(t.TempDir(), "Vair.exe")
	if err := os.WriteFile(plain, []byte("MZ"), 0o600); err != nil {
		t.Fatal(err)
	}
	if startsThisProgram(plain) {
		t.Error("a file with no version resource was claimed as Vair 2")
	}
	if startsThisProgram(filepath.Join(t.TempDir(), "gone.exe")) || startsThisProgram("") {
		t.Error("an entry for a missing file was claimed")
	}
	// Version 10, but not Vair: the version alone does not make it ours.
	if np := filepath.Join(os.Getenv("SystemRoot"), "System32", "notepad.exe"); fileExists(np) && startsThisProgram(np) {
		t.Error("another program with a version above 2 was claimed")
	}
	// Another copy of Vair 2, where a build has left one: it shares this
	// program's settings, so it answers to this switch.
	if built, _ := filepath.Abs(filepath.Join("..", "..", "bin", "Vair.exe")); built != "" {
		if fileExists(built) && !startsThisProgram(built) {
			t.Errorf("the built %s was not recognised as Vair 2", built)
		}
	}
}
