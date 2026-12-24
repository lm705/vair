package dpirun

import (
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"vair/helper/api"
)

// TestMain is also the engine of the tests below, which start this program as
// winws2 with what it is to do in the environment.
func TestMain(m *testing.M) {
	switch os.Getenv("VAIR_TEST_ENGINE") {
	case "":
		os.Exit(m.Run())
	case "ready":
		fmt.Println("windivert initialized. capture is started.")
	case "bad script":
		fmt.Println("windivert initialized. capture is started.")
		fmt.Fprintln(os.Stderr, "LUA ERROR: no such function")
		os.Exit(87)
	}
	time.Sleep(20 * time.Second)
}

func startTestEngine(t *testing.T, does string) (time.Duration, error) {
	t.Helper()
	t.Setenv("VAIR_TEST_ENGINE", does)
	dir := t.TempDir() // goes after the engine that runs in it
	d := &WinwsEngine{Path: os.Args[0]}
	t.Cleanup(d.Stop)
	t0 := time.Now()
	err := d.Start(dir, nil, "p", func(api.LogLine) {}, nil)
	return time.Since(t0), err
}

// An engine that says it is ready is not waited for as long as one that says
// nothing, and one that ends right after that is still a failed start.
func TestAStartEndsWhenTheEngineIsReady(t *testing.T) {
	if took, err := startTestEngine(t, "ready"); err != nil || took > StartupWait/2 {
		t.Errorf("ready: %v after %v", err, took)
	}
	if _, err := startTestEngine(t, "bad script"); err == nil || !strings.Contains(err.Error(), "no such function") {
		t.Errorf("a bad script: %v", err)
	}
	if took, err := startTestEngine(t, "silent"); err != nil || took < StartupWait {
		t.Errorf("silent: %v after %v", err, took)
	}
}
