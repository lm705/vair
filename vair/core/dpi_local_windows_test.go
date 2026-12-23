//go:build windows

package core

import (
	"net"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"vair/helper/api"
	"vair/helper/dpirun"

	"vair/internal/tunclient"
)

// fakeRunner stands in for winws2.
type fakeRunner struct {
	mu      sync.Mutex
	running bool
	stops   int
}

func (f *fakeRunner) Start(string, []string, string, func(api.LogLine), func()) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.running = true
	return nil
}
func (f *fakeRunner) Stop() {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.running = false
	f.stops++
}
func (f *fakeRunner) Status() api.DPIState {
	f.mu.Lock()
	defer f.mu.Unlock()
	return api.DPIState{Running: f.running}
}

// The in-process runtime speaks the helper's DPI requests: the app's client
// greets it, asks it what it has and what it runs, and gets the helper's
// refusals — the client code above dialDPI cannot tell the two apart.
func TestLocalDPIServesTheHelperProtocol(t *testing.T) {
	dir := t.TempDir()
	eng := &fakeRunner{}
	w := &dpirun.Win{
		Store:  dpirun.NewStore(dir, appVersion),
		Engine: eng,
		TS: dpirun.NewTCPTimestampsWith(filepath.Join(dir, dpirun.TCPTSMarker),
			func() (bool, error) { return true, nil }, func(bool) error { return nil }),
		BinDir: dir,
		Turn:   &sync.Mutex{},
	}
	client, server := net.Pipe()
	done := make(chan struct{})
	go func() { serveLocalDPI(w, server); close(done) }()
	h, err := tunclient.New(client)
	if err != nil {
		t.Fatalf("handshake: %v", err)
	}
	st, err := h.DPIStatus()
	if err != nil || st.Running {
		t.Errorf("status: %+v, %v", st, err)
	}
	if m, err := h.DPIManifest(); err != nil || len(m.Presets) != 0 {
		t.Errorf("manifest with no bundle: %+v, %v", m, err)
	}
	if _, err := h.DPIStart("general", []string{"discord"}, nil, nil, false, nil, nil); err == nil || !strings.Contains(err.Error(), "no DPI bundle") {
		t.Errorf("a start with no bundle: %v", err)
	}
	if _, err := h.StartTUN(nil, false, false, false, nil); err == nil {
		t.Error("a request only the service can answer was accepted")
	}
	h.Close()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("the server did not end with the connection")
	}
}
