package crash

import (
	"os"
	"os/exec"
	"runtime/debug"
	"strings"
	"testing"
)

// The test starts itself again to crash.
func TestACrashIsKept(t *testing.T) {
	if dir := os.Getenv("VAIR_TEST_CRASH"); dir != "" {
		if _, err := Keep(dir); err != nil {
			t.Fatal(err)
		}
		done := make(chan int)
		go func() { panic("no way to secret.example.com") }()
		<-done
	}
	dir := t.TempDir()
	t.Cleanup(func() { _ = debug.SetCrashOutput(nil, debug.CrashOptions{}) }) // or Windows does not let the folder go
	if text, _ := Last(dir); text != "" {
		t.Errorf("before any crash: %q", text)
	}
	c := exec.Command(os.Args[0], "-test.run=^TestACrashIsKept$")
	c.Env = append(os.Environ(), "VAIR_TEST_CRASH="+dir)
	if err := c.Run(); err == nil {
		t.Fatal("it did not crash")
	}
	for i := range 2 { // and it is there after a start with no crash
		if crashed, err := Keep(dir); err != nil || crashed != (i == 0) {
			t.Fatal(crashed, err)
		}
		text, when := Last(dir)
		if !strings.Contains(text, "panic: no way to (name)") || !strings.Contains(text, "crash_test.go:") || strings.Contains(text, "secret") || when.IsZero() {
			t.Errorf("%v %s", when, text)
		}
	}
}
