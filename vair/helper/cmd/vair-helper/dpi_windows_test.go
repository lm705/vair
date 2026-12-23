package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"vair/helper/api"
	"vair/helper/dpirun"
	"vair/helper/zapret"
)

// fakeDPI stands in for the winws2 runner so the handlers can be tested without
// a process. fail makes the next start fail, as a bad bundle would.
type fakeDPI struct {
	mu       sync.Mutex
	starts   int
	stops    int
	running  bool
	preset   string
	args     []string // the command line of the last successful start
	fail     error
	onGiveUp func()
}

func (f *fakeDPI) Start(_ string, args []string, preset string, _ func(api.LogLine), onGiveUp func()) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.starts++
	if f.fail != nil {
		return f.fail
	}
	f.running, f.preset, f.args, f.onGiveUp = true, preset, args, onGiveUp
	return nil
}

// giveUp plays the engine exiting for good: the runner drops it and calls the
// handler's onGiveUp, as the real supervisor does after its last restart.
func (f *fakeDPI) giveUp() {
	f.mu.Lock()
	f.running, f.preset = false, ""
	cb := f.onGiveUp
	f.mu.Unlock()
	if cb != nil {
		cb()
	}
}
func (f *fakeDPI) Stop() {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.running {
		f.stops++
	}
	f.running, f.preset = false, ""
}
func (f *fakeDPI) Status() api.DPIState {
	f.mu.Lock()
	defer f.mu.Unlock()
	return api.DPIState{Running: f.running, Preset: f.preset}
}

// writeBundleDir lays down a minimal valid bundle in dir — a plain preset, one
// with a game section, a service with its list — and a manifest that lists each
// file with the right checksum.
func writeBundleDir(t *testing.T, store *dpirun.Store, dir, version string) {
	t.Helper()
	files := map[string][]byte{
		"presets/general.txt": []byte("--new\n--lua-desync=multisplit:pos=1\n"),
		"presets/voice.txt": []byte("--filter-tcp=443 --lua-desync=multisplit:pos=1 --new\n" +
			"#@game\n--filter-udp=50000-50100 --filter-l7=discord,stun --lua-desync=fake:blob=0x00 --new\n#@end\n"),
		"lists/sites.txt": []byte("# the sites\nexample.org\n^exact.example.net\n"),
		"vpn/split.txt":   []byte("--payload=tls_client_hello\n--lua-desync=fake:blob=fake_default_tls:tcp_md5\n--lua-desync=multisplit:pos=1,midsld\n"),
		"vpn/wide.txt":    []byte("--filter-tcp=443\n--lua-desync=multisplit:pos=1\n"),
		"vpn/quic.txt":    []byte("--payload=quic_initial\n--lua-desync=fake:blob=fake_default_quic:repeats=6\n"),
		"vpn/wg.txt":      []byte("--lua-desync=fake:blob=0x00:repeats=6:payload=wireguard_initiation,unknown\n"),
		"vpn/udpall.txt":  []byte("--payload=all\n--lua-desync=fake:blob=0x00:repeats=6\n"),
	}
	m := zapret.Manifest{
		Version: version,
		Files:   map[string]string{},
		Presets: []zapret.Preset{
			{ID: "general", Name: map[string]string{"en": "General"}, File: "presets/general.txt"},
			{ID: "voice", Name: map[string]string{"en": "Voice"}, File: "presets/voice.txt", Game: true},
		},
		Services: []zapret.DomSet{{ID: "sites", Name: map[string]string{"en": "Sites"}, File: "lists/sites.txt"}},
		VPN: []zapret.Preset{
			{ID: "split", Name: map[string]string{"en": "Split"}, File: "vpn/split.txt"},
			{ID: "wide", Name: map[string]string{"en": "Widens itself"}, File: "vpn/wide.txt"},
			{ID: "quic", Name: map[string]string{"en": "QUIC"}, File: "vpn/quic.txt", Kind: api.VPNProtoQUIC},
			{ID: "wg", Name: map[string]string{"en": "WireGuard"}, File: "vpn/wg.txt", Kind: api.VPNProtoWireGuard},
			{ID: "udpall", Name: map[string]string{"en": "Every packet"}, File: "vpn/udpall.txt", Kind: api.VPNProtoQUIC},
		},
	}
	for rel, body := range files {
		sum := sha256.Sum256(body)
		m.Files[rel] = hex.EncodeToString(sum[:])
		full := filepath.Join(dir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(full), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, body, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	mb, _ := json.Marshal(m)
	if err := os.WriteFile(store.ManifestFile(dir), mb, 0o600); err != nil {
		t.Fatal(err)
	}
}

// seedCurrent installs a bundle as the active one, bypassing stage (which needs
// the release signing key).
func seedCurrent(t *testing.T, store *dpirun.Store, version string, confirmed bool) {
	t.Helper()
	writeBundleDir(t, store, store.CurrentDir(), version)
	store.Load()
	store.SetConfirmed(confirmed)
}

func seat(user, sid string, id uint32) client {
	return client{user: user, sid: sid, sessionID: id}
}

func TestDPIOwnership(t *testing.T) {
	srv, _, _ := testServer(t)
	fake := &fakeDPI{}
	srv.dpi = fake
	seedCurrent(t, srv.bundles, "2026.10.24", true)

	a := &session{who: seat("alice", "S-1-5-21-a", 1), greeted: true}
	b := &session{who: seat("bob", "S-1-5-21-b", 2), greeted: true}

	if err := srv.startDPI(a, &api.Request{Preset: "general", Domains: []string{"example.com"}}); err != nil {
		t.Fatalf("alice could not start: %v", err)
	}
	if srv.dpiOwner != a {
		t.Fatal("alice did not become the DPI owner")
	}
	// Bob is another seat: he may not drive it.
	if err := srv.startDPI(b, &api.Request{Preset: "general", Domains: []string{"example.com"}}); err == nil {
		t.Fatal("bob started DPI that belongs to alice")
	}
	if err := srv.stopDPI(b); err == nil {
		t.Fatal("bob stopped DPI that belongs to alice")
	}
	// Alice stops; ownership clears; now bob may start.
	if err := srv.stopDPI(a); err != nil {
		t.Fatalf("alice could not stop: %v", err)
	}
	if srv.dpiOwner != nil {
		t.Fatal("ownership not cleared on stop")
	}
	if err := srv.startDPI(b, &api.Request{Preset: "general", Domains: []string{"example.com"}}); err != nil {
		t.Fatalf("bob could not start after alice stopped: %v", err)
	}
	if srv.dpiOwner != b {
		t.Fatal("bob did not become the owner")
	}
}

func TestDPIStartUnknownPreset(t *testing.T) {
	srv, _, _ := testServer(t)
	srv.dpi = &fakeDPI{}
	seedCurrent(t, srv.bundles, "v", true)
	a := &session{who: seat("alice", "S-1-5-21-a", 1), greeted: true}
	if err := srv.startDPI(a, &api.Request{Preset: "nope"}); err == nil {
		t.Fatal("started a preset the bundle does not define")
	}
	if srv.dpiOwner != nil {
		t.Fatal("a failed start still took ownership")
	}
}

func TestDPIStartNoBundle(t *testing.T) {
	srv, _, _ := testServer(t)
	srv.dpi = &fakeDPI{}
	a := &session{who: seat("alice", "S-1-5-21-a", 1), greeted: true}
	if err := srv.startDPI(a, &api.Request{Preset: "general", Domains: []string{"example.com"}}); err == nil {
		t.Fatal("started DPI with no bundle installed")
	}
}

func TestDPIStartNoSelection(t *testing.T) {
	// A start that selects no service and types no domain is refused: with no
	// hostlist the preset would desync all matching traffic, not chosen sites.
	srv, _, _ := testServer(t)
	srv.dpi = &fakeDPI{}
	seedCurrent(t, srv.bundles, "v", true)
	a := &session{who: seat("alice", "S-1-5-21-a", 1), greeted: true}
	if err := srv.startDPI(a, &api.Request{Preset: "general"}); err == nil {
		t.Fatal("started DPI with nothing selected")
	}
	if srv.dpiOwner != nil {
		t.Fatal("a refused start took ownership")
	}
}

func TestDPIRollbackOnFailedStart(t *testing.T) {
	srv, _, _ := testServer(t)
	srv.dpi = &fakeDPI{fail: errors.New("winws2 would not come up")}

	// A previous bundle (v1) is on disk, and a freshly staged one (v2) is
	// current but not yet confirmed — the shape right after an update.
	writeBundleDir(t, srv.bundles, srv.bundles.PreviousDir(), "v1")
	seedCurrent(t, srv.bundles, "v2", false)

	a := &session{who: seat("alice", "S-1-5-21-a", 1), greeted: true}
	err := srv.startDPI(a, &api.Request{Preset: "general", Domains: []string{"example.com"}})
	if err == nil {
		t.Fatal("a failed start reported success")
	}
	if m, _ := srv.bundles.Current(); m == nil || m.Version != "v1" {
		t.Fatalf("bundle was not rolled back to v1: %+v", m)
	}
	if srv.dpiOwner != nil {
		t.Fatal("a failed start took ownership")
	}
}

func TestBundleStoreRotateAndRollback(t *testing.T) {
	store := dpirun.NewStore(t.TempDir(), version)

	writeBundleDir(t, store, store.StagingDir(), "v1")
	if err := store.Rotate(store.StagingDir()); err != nil {
		t.Fatal(err)
	}
	writeBundleDir(t, store, store.StagingDir(), "v2")
	if err := store.Rotate(store.StagingDir()); err != nil {
		t.Fatal(err)
	}
	store.Load() // current is v2
	if m, _ := store.Current(); m.Version != "v2" {
		t.Fatalf("current is %q, want v2", m.Version)
	}

	// A fresh (unconfirmed) v2 rolls back to v1.
	store.SetConfirmed(false)
	reverted, err := store.Rollback()
	if err != nil || !reverted {
		t.Fatalf("rollback: reverted=%v err=%v", reverted, err)
	}
	if m, _ := store.Current(); m.Version != "v1" {
		t.Fatalf("after rollback current is %q, want v1", m.Version)
	}

	// A confirmed bundle does not roll back.
	store.MarkConfirmed()
	if reverted, _ := store.Rollback(); reverted {
		t.Fatal("a confirmed bundle was rolled back")
	}
}

// A new bundle that cannot be put in place leaves the one in use where it was:
// the store goes on offering it, so its files have to be there.
func TestBundleStoreKeepsTheBundleWhenTheNewOneWillNotGoIn(t *testing.T) {
	store := dpirun.NewStore(t.TempDir(), version)
	writeBundleDir(t, store, store.StagingDir(), "v1")
	if err := store.Rotate(store.StagingDir()); err != nil {
		t.Fatal(err)
	}
	store.Load()
	if err := store.Rotate(store.StagingDir()); err == nil { // nothing was staged
		t.Fatal("a missing bundle went in")
	}
	m, dir := store.Current()
	if m == nil || m.Version != "v1" {
		t.Fatalf("current is %+v, want v1", m)
	}
	if _, err := os.Stat(store.ManifestFile(dir)); err != nil {
		t.Errorf("the bundle in use is not in its place: %v", err)
	}
}

// A restart that is refused must leave the running engine's list of the user's
// own domains as it was. It used to be rewritten — or, for an empty selection,
// deleted — while the request was still being checked.
func TestDPIRefusedRestartKeepsTheUserDomains(t *testing.T) {
	srv, _, _ := testServer(t)
	srv.dpi = &fakeDPI{}
	seedCurrent(t, srv.bundles, "v", true)
	a := &session{who: seat("alice", "S-1-5-21-a", 1), greeted: true}

	if err := srv.startDPI(a, &api.Request{Preset: "general", Domains: []string{"*.Example.com", "second.example"}}); err != nil {
		t.Fatalf("start: %v", err)
	}
	before, err := os.ReadFile(srv.bundles.RuntimeHostlist())
	if err != nil {
		t.Fatalf("the user-domain list was not written: %v", err)
	}
	// The wildcard prefix is gone: the hostlist has no wildcards.
	if string(before) != "example.com\nsecond.example\n" {
		t.Fatalf("user-domain list = %q", before)
	}

	// Refused: nothing selected, then a domain that is not one, then a preset
	// the bundle does not have.
	for _, req := range []*api.Request{
		{Preset: "general"},
		{Preset: "general", Domains: []string{"https://not.a/bare-host"}},
		{Preset: "missing", Domains: []string{"other.example"}},
	} {
		if err := srv.startDPI(a, req); err == nil {
			t.Fatalf("a bad restart was accepted: %+v", req)
		}
		after, err := os.ReadFile(srv.bundles.RuntimeHostlist())
		if err != nil || string(after) != string(before) {
			t.Fatalf("a refused restart touched the running engine's list: %q, %v", after, err)
		}
	}
	if st := srv.dpi.Status(); !st.Running {
		t.Fatal("a refused restart stopped the running engine")
	}
}

// The game section reaches the command line only when the game filter is on,
// without the hostlist, and with its ports in the capture.
func TestDPIGameFilter(t *testing.T) {
	srv, _, _ := testServer(t)
	fake := &fakeDPI{}
	srv.dpi = fake
	seedCurrent(t, srv.bundles, "v", true)
	a := &session{who: seat("alice", "S-1-5-21-a", 1), greeted: true}

	if err := srv.startDPI(a, &api.Request{Preset: "voice", Services: []string{"sites"}}); err != nil {
		t.Fatalf("start: %v", err)
	}
	off := strings.Join(fake.args, " ")
	if strings.Contains(off, "discord,stun") || !strings.Contains(off, "--wf-udp-out=443 ") {
		t.Errorf("game filter off, but the game section or its ports are there:\n%s", off)
	}
	if !strings.Contains(off, "--hostlist=lists/sites.txt") {
		t.Errorf("the selected service's list is missing:\n%s", off)
	}

	if err := srv.startDPI(a, &api.Request{Preset: "voice", Services: []string{"sites"}, GameFilter: true}); err != nil {
		t.Fatalf("restart with the game filter: %v", err)
	}
	on := strings.Join(fake.args, " ")
	if !strings.Contains(on, "--filter-l7=discord,stun") || !strings.Contains(on, "--wf-udp-out=443,50000-50100") {
		t.Errorf("game filter on, but the game section or its ports are missing:\n%s", on)
	}
	if n := strings.Count(on, "--hostlist="); n != 1 {
		t.Errorf("want the hostlist on the site profile only, found %d:\n%s", n, on)
	}
	// On a preset that has no game section the switch changes nothing.
	if err := srv.startDPI(a, &api.Request{Preset: "general", Services: []string{"sites"}, GameFilter: true}); err != nil {
		t.Fatalf("game filter on a preset without the section: %v", err)
	}
	if got := strings.Join(fake.args, " "); !strings.Contains(got, "--wf-udp-out=443 ") {
		t.Errorf("a preset without a game section widened the capture:\n%s", got)
	}
}

// When the engine exits for good the owner is told, with a frame nobody asked
// for — otherwise the app's switch goes on showing a bypass that is gone.
func TestDPIGiveUpTellsTheOwner(t *testing.T) {
	srv, _, _ := testServer(t)
	fake := &fakeDPI{}
	srv.dpi = fake
	seedCurrent(t, srv.bundles, "2026.11.10", true)
	c := connect(t, srv, alice)

	if err := srv.startDPI(c.s, &api.Request{Preset: "general", Services: []string{"sites"}}); err != nil {
		t.Fatalf("start: %v", err)
	}
	fake.giveUp()

	select {
	case r := <-c.frames:
		if r == nil || r.ID != 0 || r.DPI == nil {
			t.Fatalf("want an unsolicited DPI state, got %+v", r)
		}
		if r.DPI.Running {
			t.Error("the state says the engine still runs")
		}
		if r.DPI.BundleVersion != "2026.11.10" {
			t.Errorf("bundle version = %q", r.DPI.BundleVersion)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("the owner was not told that the engine gave up")
	}
	if srv.dpiOwner != nil {
		t.Error("the engine gave up and still has an owner")
	}
}

// dpi_lists hands the app the selected services' domains, read from the staged
// bundle and checked against the manifest.
func TestDPIListsOp(t *testing.T) {
	srv, _, _ := testServer(t)
	srv.dpi = &fakeDPI{}
	c := connect(t, srv, alice)

	if r := c.do(t, srv, &api.Request{Op: api.OpDPILists, Services: []string{"sites"}}); r.Error == "" {
		t.Fatal("lists were served with no bundle installed")
	}
	seedCurrent(t, srv.bundles, "v", true)
	r := c.do(t, srv, &api.Request{Op: api.OpDPILists, Services: []string{"sites", "gone-with-an-old-bundle"}})
	if r.Error != "" {
		t.Fatalf("dpi_lists: %s", r.Error)
	}
	got := r.DPILists["sites"]
	if len(got) != 2 || got[0] != "example.org" || got[1] != "exact.example.net" {
		t.Errorf("sites = %v", got)
	}
	if _, ok := r.DPILists["gone-with-an-old-bundle"]; ok {
		t.Error("a service the bundle does not define came back")
	}

	// A list changed on disk no longer matches the manifest and is not served.
	if err := os.WriteFile(filepath.Join(srv.bundles.CurrentDir(), "lists", "sites.txt"), []byte("evil.example\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if r := c.do(t, srv, &api.Request{Op: api.OpDPILists, Services: []string{"sites"}}); r.Error == "" {
		t.Error("a list that does not match its checksum was served")
	}
}
