package core

import (
	"os"
	"testing"

	"vair/internal/osutil"
)

// TestMain redirects the app's data directory to a throwaway temp folder for the
// entire test run. Any test that exercises a handler which calls saveTabs() /
// saveSettings() would otherwise overwrite the user's real config (tabs.json,
// settings.json). This safety net makes that impossible — every test writes to
// the temp dir.
//
// It uses osutil.SetAppRootForTest rather than setting LOCALAPPDATA/APPDATA. Those two
// variables only ever meant anything on Windows; on Linux appRootDir reads
// XDG_DATA_HOME, so an env-based override would have quietly stopped protecting
// the real profile on exactly one of the two platforms — the kind of failure
// nobody notices until a test run eats their config.
//
// This file is dev-only (Go excludes *_test.go from builds). DO NOT remove it,
// and DO NOT point osutil.AppDir() at the real profile in tests.
func TestMain(m *testing.M) {
	// Stands in for an engine binary: engineversion_test runs this test binary
	// as "<engine> version" and reads what it prints.
	if v := os.Getenv("VAIR_FAKE_ENGINE_VERSION"); v != "" && len(os.Args) > 1 && os.Args[len(os.Args)-1] == "version" {
		os.Stdout.WriteString(v + "\n")
		os.Exit(0)
	}
	runFakeEngine() // the connection tests run it as xray and sing-box
	// No test shows a real notification, nor writes the notification identity
	// to the registry of the machine it runs on (see notifyMuted).
	notifyMuted.Store(true)
	// And none of them talks to a Vair helper service the machine may have.
	testWithoutService()
	// Nor does the connection of the machine they run on change what they build.
	uplinkForwards = func() (bool, bool) { return false, true }
	systemDNSAddrs = func() []string { return nil }
	tmp, err := os.MkdirTemp("", "vair-test-")
	if err != nil {
		// Without a folder of their own the tests would work in the program's.
		os.Stderr.WriteString(err.Error() + "\n")
		os.Exit(1)
	}
	osutil.SetAppRootForTest(tmp)
	code := m.Run()
	os.RemoveAll(tmp)
	os.Exit(code)
}
