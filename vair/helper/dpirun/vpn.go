package dpirun

import (
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"

	"vair/helper/api"
	"vair/helper/zapret"
)

// The bypass for the VPN servers' handshake, as a start plans it and the store
// keeps it (see zapret/vpn.go for what the profile is). The servers go into
// files of the store's runtime directory, beside the user's own domains, and the
// engine re-reads them when they change — so a new set of servers needs no
// restart, as long as it needs no port the engine was not started with and no
// address the start kept out of the capture.

// ErrVPNRestart says the new servers cannot be handed to the running engine:
// it has to be started again with them.
var ErrVPNRestart = errors.New("the new VPN servers need the bypass to be started again")

// vpnRun is the VPN bypass of the running engine, as the store keeps it for a
// later change of servers and for the status.
type vpnRun struct {
	strategy   string
	named, any bool                // which of the two profiles the engine has
	namedPorts []zapret.PortRange  // the ports each profile filters on
	anyPorts   []zapret.PortRange  //
	excluded   map[netip.Addr]bool // addresses the start kept out of the capture
	targets    int
}

// VPNFiles are the runtime files the VPN profile reads.
func (s *Store) VPNFiles() zapret.VPNFiles {
	d := s.runtimeDir()
	return zapret.VPNFiles{
		NamedIPs: filepath.Join(d, "vpn-named-ip.txt"),
		Names:    filepath.Join(d, "vpn-names.txt"),
		AnyIPs:   filepath.Join(d, "vpn-ip.txt"),
	}
}

// Run is what one engine start runs: the planned profiles, the user's own
// domains and the VPN servers still to be written, and what to call it.
type Run struct {
	Plan    zapret.Plan
	Domains []string
	// Preset is the site preset, "" when the start has only the VPN servers.
	Preset string
	// VPN is the strategy id and the servers; nil when there is no VPN bypass.
	VPN      *zapret.VPNContents
	VPNID    string
	VPNCount int
}

// Label is what the engine reports as its preset: the site preset, or the VPN
// strategy when there are no sites.
func (r Run) Label() string {
	if r.Preset != "" {
		return r.Preset
	}
	return "vpn:" + r.VPNID
}

// VPNAddrs are the addresses the VPN profile applies to.
func (r Run) VPNAddrs() map[netip.Addr]bool {
	out := map[netip.Addr]bool{}
	if r.VPN == nil {
		return out
	}
	for _, list := range [][]string{r.VPN.NamedIPs, r.VPN.AnyIPs} {
		for _, s := range list {
			if a, err := netip.ParseAddr(s); err == nil {
				out[a] = true
			}
		}
	}
	return out
}

// Excluded are the VPN servers the start keeps out of the capture: those of the
// request that the VPN profile does not take — a server the bypass works on
// has to reach the engine.
func (r Run) Excluded(serverIPs []string) []netip.Addr {
	take := r.VPNAddrs()
	var out []netip.Addr
	for _, ip := range serverIPs {
		a, err := netip.ParseAddr(ip)
		if err != nil {
			continue
		}
		a = a.Unmap()
		if !take[a] {
			out = append(out, a)
		}
	}
	return out
}

// PlanRun plans a start: the site preset when sites are chosen, the VPN
// profile in front of it when a strategy is, and refuses a start with neither.
func PlanRun(store *Store, m *zapret.Manifest, dir string, req *api.Request) (Run, error) {
	var r Run
	sites := len(req.Services) > 0 || len(req.Domains) > 0 || len(req.Subnets) > 0
	vpn := req.VPN != nil && req.VPN.Strategy != ""
	if !sites && !vpn {
		return r, errors.New("choose at least one DPI-bypass service, add a domain, or turn on the bypass for the VPN servers")
	}
	if sites {
		preset, ok := m.Preset(req.Preset)
		if !ok {
			return r, fmt.Errorf("the bundle has no preset %q", req.Preset)
		}
		plan, domains, err := PlanPreset(store, m, dir, preset, req)
		if err != nil {
			return r, err
		}
		r.Plan, r.Domains, r.Preset = plan, domains, preset.ID
	}
	if vpn {
		groups, blobs, c, n, err := planVPN(store, m, dir, req.VPN)
		if err != nil {
			return r, err
		}
		// In front: the engine takes the first profile that matches.
		r.Plan.Groups = append(groups, r.Plan.Groups...)
		for _, b := range blobs {
			r.Plan.Blobs = appendOnce(r.Plan.Blobs, b)
		}
		r.VPN, r.VPNID, r.VPNCount = &c, req.VPN.Strategy, n
	}
	// Vair's own Lua, when this bundle has it: the strategies that call its
	// functions came in the same bundle.
	if _, ok := m.Files[zapret.VairLua]; ok {
		r.Plan.Lua = []string{zapret.VairLua}
	}
	return r, nil
}

// planVPN reads and gates the strategy and checks the servers.
func planVPN(store *Store, m *zapret.Manifest, dir string, v *api.DPIVPN) (groups []zapret.Group, blobs []string, c zapret.VPNContents, n int, err error) {
	st, ok := m.VPNStrategy(v.Strategy)
	if !ok {
		return nil, nil, c, 0, fmt.Errorf("the bundle has no VPN strategy %q", v.Strategy)
	}
	data, err := os.ReadFile(filepath.Join(dir, filepath.FromSlash(st.File)))
	if err != nil {
		return nil, nil, c, 0, fmt.Errorf("read the VPN strategy: %w", err)
	}
	if err := m.VerifyFile(st.File, data); err != nil {
		return nil, nil, c, 0, err
	}
	args, blobs, err := zapret.ParseVPNStrategy(data)
	if err != nil {
		return nil, nil, c, 0, fmt.Errorf("VPN strategy %q: %w", st.ID, err)
	}
	targets, err := zapret.CleanVPNTargets(v.Targets)
	if err != nil {
		return nil, nil, c, 0, err
	}
	if len(targets) == 0 {
		return nil, nil, c, 0, errors.New("there are no VPN servers to apply the bypass to")
	}
	c = zapret.SplitVPNTargets(targets)
	return zapret.VPNGroups(args, c, store.VPNFiles()), blobs, c, len(targets), nil
}

// WriteVPN writes the servers of a start that is going ahead and remembers what
// the engine runs, for a later change of servers. With no VPN bypass the files
// are removed. excluded are the addresses the start keeps out of the capture.
func (s *Store) WriteVPN(r Run, excluded []netip.Addr) error {
	s.mu.Lock()
	s.vpn = vpnRun{}
	s.mu.Unlock()
	if r.VPN == nil {
		s.removeVPNFiles()
		return nil
	}
	if err := s.writeVPNFiles(*r.VPN); err != nil {
		return err
	}
	ex := map[netip.Addr]bool{}
	for _, a := range excluded {
		ex[a] = true
	}
	s.mu.Lock()
	s.vpn = vpnRun{
		strategy: r.VPNID, named: len(r.VPN.NamedIPs) > 0, any: len(r.VPN.AnyIPs) > 0,
		namedPorts: r.VPN.NamedPorts, anyPorts: r.VPN.AnyPorts, excluded: ex, targets: r.VPNCount,
	}
	s.mu.Unlock()
	return nil
}

// UpdateVPNTargets replaces the servers of the running engine's VPN profile.
// ErrVPNRestart when they need a new start: the engine has a profile only for
// the kinds of server it started with — and a profile's file must never go
// empty, which the engine reads as no filter — and captures only the ports and
// addresses it started with.
func (s *Store) UpdateVPNTargets(in []api.DPIVPNTarget) error {
	s.mu.Lock()
	cur := s.vpn
	s.mu.Unlock()
	if cur.strategy == "" {
		return errors.New("the bypass runs no strategy for the VPN servers")
	}
	targets, err := zapret.CleanVPNTargets(in)
	if err != nil {
		return err
	}
	if len(targets) == 0 {
		return errors.New("there are no VPN servers to apply the bypass to")
	}
	c := zapret.SplitVPNTargets(targets)
	if (len(c.NamedIPs) > 0) != cur.named || (len(c.AnyIPs) > 0) != cur.any ||
		!zapret.PortsCovered(c.NamedPorts, cur.namedPorts) || !zapret.PortsCovered(c.AnyPorts, cur.anyPorts) {
		return ErrVPNRestart
	}
	for _, t := range targets {
		if cur.excluded[t.IP] {
			return ErrVPNRestart
		}
	}
	if err := s.writeVPNFiles(c); err != nil {
		return err
	}
	s.mu.Lock()
	if s.vpn.strategy == cur.strategy {
		s.vpn.targets = len(targets)
	}
	s.mu.Unlock()
	return nil
}

// VPNState is the strategy of the running VPN bypass and how many servers it
// has, for the status; "" and 0 when there is none.
func (s *Store) VPNState() (string, int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.vpn.strategy, s.vpn.targets
}

// writeVPNFiles writes the three lists, each whole or not at all: the engine
// re-reads a list when it changes, and a list caught half-written would leave
// servers out for as long as it takes the next change to come. A list of a
// kind with no servers is removed.
func (s *Store) writeVPNFiles(c zapret.VPNContents) error {
	if err := os.MkdirAll(s.runtimeDir(), 0o755); err != nil {
		return fmt.Errorf("create the runtime directory: %w", err)
	}
	f := s.VPNFiles()
	for _, w := range []struct {
		path    string
		entries []string
	}{{f.NamedIPs, c.NamedIPs}, {f.Names, c.Names}, {f.AnyIPs, c.AnyIPs}} {
		if len(w.entries) == 0 {
			os.Remove(w.path) //nolint:errcheck
			continue
		}
		if err := writeWhole(w.path, zapret.ListBody(w.entries)); err != nil {
			return fmt.Errorf("write the VPN server list: %w", err)
		}
	}
	return nil
}

// writeWhole writes path through a temporary file renamed over it. World-
// readable like the user's domain list: the Linux engine reads it after
// dropping to an unprivileged uid.
func writeWhole(path string, body []byte) error {
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, body, 0o644); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		os.Remove(tmp) //nolint:errcheck
		return err
	}
	return nil
}

func (s *Store) removeVPNFiles() {
	f := s.VPNFiles()
	for _, p := range []string{f.NamedIPs, f.Names, f.AnyIPs} {
		os.Remove(p) //nolint:errcheck
	}
}

func appendOnce(xs []string, x string) []string {
	for _, y := range xs {
		if y == x {
			return xs
		}
	}
	return append(xs, x)
}
