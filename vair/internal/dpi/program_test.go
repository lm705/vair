package dpi

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"sync"
	"testing"
	"time"

	"vair/helper/api"

	"vair/internal/enginecfg"
	"vair/internal/link"
	"vair/internal/tunclient"
)

// program is the rest of Vair as the bypass sees it (host.go), for the tests.
var program struct {
	sync.Mutex
	settings Settings
	session  SessionState
	carries  bool
	tab      []string
}

func init() {
	program.settings.GameFilter = true
	Logf = func(string, string, ...any) {}
	Load = func() Settings {
		program.Lock()
		defer program.Unlock()
		return program.settings
	}
	Change = func(edit func(*Settings)) (old, now Settings) {
		program.Lock()
		defer program.Unlock()
		old = program.settings
		edit(&program.settings)
		return old, program.settings
	}
	Emit = func(string, any) {}
	Session = func() SessionState {
		program.Lock()
		defer program.Unlock()
		return program.session
	}
	Carries = func() bool {
		program.Lock()
		defer program.Unlock()
		return program.carries
	}
	Reconnect = func(string) {}
	OpenTab = func() []string {
		program.Lock()
		defer program.Unlock()
		return slices.Clone(program.tab)
	}
	Resolve = func(*link.Node) error { return nil }
	Ping = func(context.Context, *link.Node) int64 { return -1 }
	PingWidth = func() int { return 4 }
	TestsRunning = func() bool { return false }
	DirectDNS = func() string { return "" }
	IPv6 = func() string { return enginecfg.IPv6Blocked }
	ChannelClient = func(timeout time.Duration) *http.Client { return &http.Client{Timeout: timeout} }
	Version = "3.2.0"
	DataDir = func() string { panic("a test reads the program's data folder") }
	SingboxBin = func() string { return "" }
	// Nor does a test reach the service of the machine it runs on.
	dialEngine = func() (*tunclient.Client, error) { return nil, errors.New("a test has no service") }
	tunclient.DPIChanged = func(st api.DPIState) {
		if !st.Running {
			Recheck()
		}
	}
}

func withSettings(t *testing.T, edit func(*Settings)) {
	t.Helper()
	program.Lock()
	saved := program.settings
	edit(&program.settings)
	program.Unlock()
	t.Cleanup(func() { program.Lock(); program.settings = saved; program.Unlock() })
}

func setSession(s SessionState) {
	program.Lock()
	program.session = s
	program.Unlock()
}

// withSession is a VPN connection in that state, and none after the test.
func withSession(t *testing.T, s SessionState) {
	t.Helper()
	setSession(s)
	t.Cleanup(func() { setSession(SessionState{}) })
}

// withRunning makes the engine look as if it ran for the given sites; off when
// they are nil.
func withRunning(t *testing.T, sites []string) {
	t.Helper()
	t.Cleanup(Pretend(sites))
}

func mustNode(t *testing.T, raw string) *link.Node {
	t.Helper()
	n, err := link.ParseNode(raw)
	if err != nil {
		t.Fatalf("parse %.20s: %v", raw, err)
	}
	return n
}
