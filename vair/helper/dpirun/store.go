package dpirun

import (
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"vair/helper/api"
	"vair/helper/zapret"
)

// ── bundle store ─────────────────────────────────────────────────────────────
//
// The DPI bundle on disk is the same on both platforms — verified Ed25519 +
// SHA-256, unpacked into current/, the one it replaces kept as previous for a
// rollback — so the store is shared: by the helper service on both platforms,
// and by the portable Windows app, which runs the engine itself.

// Store owns the DPI bundle directories under its root.
type Store struct {
	dir string
	// appVersion is the running program's version, which a bundle's min_vair is
	// checked against at staging.
	appVersion string

	mu        sync.Mutex
	manifest  *zapret.Manifest // the active bundle's, nil when none is staged
	confirmed bool             // a start has succeeded on the active bundle
	vpn       vpnRun           // the running engine's VPN bypass (vpn.go)
}

// NewStore is the store under dir, for a program of version appVersion.
func NewStore(dir, appVersion string) *Store { return &Store{dir: dir, appVersion: appVersion} }

func (s *Store) CurrentDir() string  { return filepath.Join(s.dir, "current") }
func (s *Store) PreviousDir() string { return filepath.Join(s.dir, "previous") }
func (s *Store) StagingDir() string  { return filepath.Join(s.dir, "staging") }
func (s *Store) ManifestFile(dir string) string {
	return filepath.Join(dir, "manifest.json")
}

// load reads the active bundle's manifest at startup. The directory is
// SYSTEM-only, and the manifest was verified when it was staged, so it is read
// back as trusted; a current directory with no readable manifest is treated as
// no bundle.
func (s *Store) Load() {
	data, err := os.ReadFile(s.ManifestFile(s.CurrentDir()))
	if err != nil {
		return
	}
	var m zapret.Manifest
	if err := json.Unmarshal(data, &m); err != nil {
		log.Printf("the active DPI bundle's manifest will not parse: %v", err)
		return
	}
	s.mu.Lock()
	s.manifest, s.confirmed = &m, true
	s.mu.Unlock()
}

func (s *Store) Current() (*zapret.Manifest, string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.manifest, s.CurrentDir()
}

// stage verifies and unpacks a new bundle, then makes it current, keeping the
// one it replaces as previous for a rollback. The caller ensures the engine is
// not running from current when this is called (a directory in use will not move).
func (s *Store) Stage(manifest []byte, sig string, archive []byte) (*zapret.Manifest, error) {
	m, err := zapret.Verify(manifest, sig)
	if err != nil {
		return nil, err
	}
	if err := m.VerifyArchive(archive); err != nil {
		return nil, err
	}
	// A bundle this build cannot run is refused here, while the one in use is
	// still in place — not discovered at the next start as an engine that dies.
	if err := m.CheckCompat(s.appVersion); err != nil {
		return nil, err
	}
	staging := s.StagingDir()
	if err := os.RemoveAll(staging); err != nil {
		return nil, fmt.Errorf("clear the staging directory: %w", err)
	}
	if err := zapret.Unpack(archive, m, staging); err != nil {
		os.RemoveAll(staging) //nolint:errcheck
		return nil, err
	}
	// Keep the manifest beside the files, so load can read it back next start.
	if err := os.WriteFile(s.ManifestFile(staging), manifest, 0o600); err != nil {
		os.RemoveAll(staging) //nolint:errcheck
		return nil, fmt.Errorf("write the manifest: %w", err)
	}
	if err := s.Rotate(staging); err != nil {
		return nil, err
	}
	s.mu.Lock()
	s.manifest, s.confirmed = m, false
	s.mu.Unlock()
	return m, nil
}

// Rotate makes staging the new current: previous is discarded, current becomes
// previous, staging becomes current. Each target is cleared first because a
// rename over an existing name fails on Windows.
func (s *Store) Rotate(staging string) error {
	if err := os.RemoveAll(s.PreviousDir()); err != nil {
		return fmt.Errorf("clear the previous bundle: %w", err)
	}
	had := false
	if _, err := os.Stat(s.CurrentDir()); err == nil {
		if err := os.Rename(s.CurrentDir(), s.PreviousDir()); err != nil {
			return fmt.Errorf("retire the current bundle: %w", err)
		}
		had = true
	}
	if err := os.Rename(staging, s.CurrentDir()); err != nil {
		// The bundle that was in use goes back: the store still offers it.
		if had {
			s.putBack(s.PreviousDir())
		}
		return fmt.Errorf("install the new bundle: %w", err)
	}
	return nil
}

// putBack returns a bundle that was moved aside to the current place. When even
// that fails there is no bundle, and the store says so rather than offer
// strategies whose files are gone.
func (s *Store) putBack(from string) {
	if os.Rename(from, s.CurrentDir()) == nil {
		return
	}
	s.mu.Lock()
	s.manifest = nil
	s.mu.Unlock()
}

// markConfirmed records that a start has succeeded on the active bundle, so it
// will not be rolled back under it.
func (s *Store) MarkConfirmed() {
	s.mu.Lock()
	s.confirmed = true
	s.mu.Unlock()
}

// rollback returns to the previous bundle after a freshly staged one failed to
// run. It reports whether it had a previous to go back to; the engine must not
// be running from current when it is called.
func (s *Store) Rollback() (bool, error) {
	s.mu.Lock()
	confirmed := s.confirmed
	s.mu.Unlock()
	if confirmed {
		return false, nil // the current bundle has run before; nothing to undo
	}
	if _, err := os.Stat(s.PreviousDir()); err != nil {
		return false, nil // no previous kept
	}
	tmp := s.StagingDir()
	if err := os.RemoveAll(tmp); err != nil {
		return false, err
	}
	had := false
	if _, err := os.Stat(s.CurrentDir()); err == nil {
		if err := os.Rename(s.CurrentDir(), tmp); err != nil {
			return false, fmt.Errorf("set the failed bundle aside: %w", err)
		}
		had = true
	}
	if err := os.Rename(s.PreviousDir(), s.CurrentDir()); err != nil {
		if had {
			s.putBack(tmp)
		}
		return false, fmt.Errorf("restore the previous bundle: %w", err)
	}
	os.RemoveAll(tmp) //nolint:errcheck
	var m zapret.Manifest
	if data, err := os.ReadFile(s.ManifestFile(s.CurrentDir())); err == nil {
		json.Unmarshal(data, &m) //nolint:errcheck
	}
	s.mu.Lock()
	s.manifest, s.confirmed = &m, true
	s.mu.Unlock()
	return true, nil
}

// ── the user's own domains ───────────────────────────────────────────────────
//
// A start's selection has two halves. The services are bundle lists, signed and
// already on disk; the user's own domains are the one input that comes from the
// app, so they are written to a file beside the bundle — never inside current/,
// which the manifest's SHA-256s cover — and the engine reads it like any
// hostlist. The list is cleaned by zapret.CleanDomains before it reaches here.

func (s *Store) runtimeDir() string      { return filepath.Join(s.dir, "runtime") }
func (s *Store) RuntimeHostlist() string { return filepath.Join(s.runtimeDir(), "user.txt") }

// writeUserDomains writes the cleaned domains to the runtime hostlist and returns
// its path, for the engine to read with --hostlist. World-readable (0644 in a
// 0755 dir) because the Linux engine reads it after dropping to an unprivileged
// uid, as it does the bundle. With no domains the file is removed and "" returned.
func (s *Store) WriteUserDomains(domains []string) (string, error) {
	if len(domains) == 0 {
		// Only this list: the VPN servers' beside it belong to the same start.
		os.Remove(s.RuntimeHostlist()) //nolint:errcheck
		return "", nil
	}
	if err := os.MkdirAll(s.runtimeDir(), 0o755); err != nil {
		return "", fmt.Errorf("create the runtime directory: %w", err)
	}
	body := strings.Join(domains, "\n") + "\n"
	if err := os.WriteFile(s.RuntimeHostlist(), []byte(body), 0o644); err != nil {
		return "", fmt.Errorf("write the user domain list: %w", err)
	}
	return s.RuntimeHostlist(), nil
}

// ClearRuntime removes the runtime files — the user's domains and the VPN
// servers — and forgets the VPN bypass. They are rewritten from the app's
// selection at each start, so a stopped engine leaves none behind.
func (s *Store) ClearRuntime() {
	os.Remove(s.RuntimeHostlist()) //nolint:errcheck
	s.removeVPNFiles()
	os.Remove(s.runtimeDir()) //nolint:errcheck — only succeeds once empty
	s.mu.Lock()
	s.vpn = vpnRun{}
	s.mu.Unlock()
}

// planSelection resolves a start's selection into the hostlist files the
// engine runs with: each chosen service's bundle file, and the runtime file of
// the user's own domains. It is the WHICH-sites half of a start, the counterpart
// to the preset's HOW (zapret.PlanPreset puts the two together, section by
// section), and it only plans: nothing is written here. The cleaned domains
// come back for the caller to write (WriteUserDomains) once the start is certain
// to go ahead — writing them while validating meant a refused restart had
// already replaced, or removed, the file the running engine reads.
//
// No services and no domains means the user chose nothing; the caller refuses
// it, because a start with no hostlist would desync all matching traffic rather
// than the selected sites.
func PlanSelection(store *Store, m *zapret.Manifest, services, domains, subnets []string, game bool) (sel zapret.Selection, clean []string, err error) {
	for _, id := range services {
		svc, ok := m.Service(id)
		if !ok {
			return sel, nil, fmt.Errorf("the staged bundle has no service %q", id)
		}
		// bundle-relative, read from the engine's cwd
		sel.Services = append(sel.Services, zapret.ServiceList{ID: id, File: svc.File})
	}
	if err := zapret.CheckServiceIDs(subnets, func(id string) bool { _, ok := m.Subnet(id); return ok }); err != nil {
		return sel, nil, err
	}
	for _, id := range subnets {
		set, _ := m.Subnet(id)
		sel.Subnets = append(sel.Subnets, zapret.ServiceList{ID: id, File: set.File})
	}
	clean, err = zapret.CleanDomains(domains)
	if err != nil {
		return sel, nil, err
	}
	if len(clean) > 0 {
		sel.Own = store.RuntimeHostlist()
	}
	sel.Game = game
	return sel, clean, nil
}

// planPreset reads the preset, checks it against the manifest and plans it for
// the selection: the shared first half of every engine's command line.
func PlanPreset(store *Store, m *zapret.Manifest, dir string, preset zapret.Preset, req *api.Request) (plan zapret.Plan, domains []string, err error) {
	data, err := os.ReadFile(filepath.Join(dir, filepath.FromSlash(preset.File)))
	if err != nil {
		return plan, nil, fmt.Errorf("read the preset: %w", err)
	}
	if err := m.VerifyFile(preset.File, data); err != nil {
		return plan, nil, err
	}
	// WHICH sites the bypass applies to: the chosen services plus the user's own
	// domains. Nothing selected is refused — a preset with no hostlist would
	// desync all matching traffic, not the chosen sites.
	sel, domains, err := PlanSelection(store, m, req.Services, req.Domains, req.Subnets, req.GameFilter)
	if err != nil {
		return plan, nil, err
	}
	if len(sel.Services) == 0 && sel.Own == "" && len(sel.Subnets) == 0 {
		return plan, nil, errors.New("choose at least one DPI-bypass service, or add a domain")
	}
	plan, err = zapret.PlanPreset(data, sel)
	return plan, domains, err
}

// MaxListDomains bounds what one dpi_lists answer carries. The lists are the
// bundle's own, so this is not a defence — it keeps an answer inside one frame
// if a bundle ever ships a list far larger than a routing rule should hold.
const MaxListDomains = 50000

// serviceLists reads the domains of the named services out of the active bundle,
// each file checked against the manifest before it is parsed. An id the bundle
// does not define is left out rather than failing the rest: the app asks with
// the user's saved selection, which may predate this bundle.
func (s *Store) ServiceLists(ids []string) (map[string][]string, error) {
	m, dir := s.Current()
	if m == nil {
		return nil, errors.New("no DPI bundle is installed")
	}
	if len(ids) > api.MaxDPIServices {
		return nil, fmt.Errorf("%d services is over the %d limit", len(ids), api.MaxDPIServices)
	}
	out := make(map[string][]string, len(ids))
	total := 0
	for _, id := range ids {
		svc, ok := m.Service(id)
		if !ok {
			continue
		}
		data, err := os.ReadFile(filepath.Join(dir, filepath.FromSlash(svc.File)))
		if err != nil {
			return nil, fmt.Errorf("read the list of %q: %w", id, err)
		}
		if err := m.VerifyFile(svc.File, data); err != nil {
			return nil, err
		}
		domains := zapret.ParseHostlist(data)
		if total+len(domains) > MaxListDomains {
			domains = domains[:MaxListDomains-total]
		}
		total += len(domains)
		out[id] = domains
	}
	return out, nil
}

// ManifestOf is what a staged bundle offers — ids and names only, no paths —
// for the window's preset and service pickers. Empty for no bundle.
func ManifestOf(m *zapret.Manifest) *api.DPIManifest {
	out := &api.DPIManifest{}
	if m == nil {
		return out
	}
	out.Version = m.Version
	for _, p := range m.Presets {
		out.Presets = append(out.Presets, api.DPIItem{ID: p.ID, Name: p.Name, Game: p.Game, Group: p.Group, IPSet: p.IPSet})
	}
	for _, s := range m.Services {
		out.Services = append(out.Services, api.DPIItem{ID: s.ID, Name: s.Name, Default: s.Default, Check: s.Check})
	}
	for _, s := range m.Subnets {
		out.Subnets = append(out.Subnets, api.DPIItem{ID: s.ID, Name: s.Name})
	}
	for _, v := range m.VPN {
		out.VPN = append(out.VPN, api.DPIItem{ID: v.ID, Name: v.Name, Group: v.Group, Kind: v.Kind})
	}
	return out
}

// SetConfirmed sets whether the active bundle counts as having run — what
// Load and MarkConfirmed set, for a test that lays a bundle down by hand.
func (s *Store) SetConfirmed(v bool) {
	s.mu.Lock()
	s.confirmed = v
	s.mu.Unlock()
}
