package main

import (
	"errors"
	"os"
	"strings"
	"testing"

	"vair/helper/api"
	"vair/helper/dpirun"
)

// profiles splits a command line at --new.
func profiles(args []string) [][]string {
	var out [][]string
	var cur []string
	for _, a := range args {
		if a == "--new" {
			if len(cur) > 0 {
				out = append(out, cur)
			}
			cur = nil
			continue
		}
		cur = append(cur, a)
	}
	if len(cur) > 0 {
		out = append(out, cur)
	}
	return out
}

func has(xs []string, x string) bool {
	for _, y := range xs {
		if y == x {
			return true
		}
	}
	return false
}

func vpnStart() *api.Request {
	return &api.Request{
		Preset: "general", Domains: []string{"example.com"},
		// The server the tunnel runs on, and one it does not take part in the bypass.
		ServerIPs: []string{"203.0.113.7", "192.0.2.99"},
		VPN: &api.DPIVPN{Strategy: "split", Targets: []api.DPIVPNTarget{
			{IP: "203.0.113.7", Port: 443, SNI: "www.example.com"},
			{IP: "198.51.100.2", Port: 8443},
		}},
	}
}

// The VPN profiles come first — the engine takes the first that matches, so a
// site recipe never gets a VPN server's handshake — the servers they take are
// not kept out of the capture, and their files hold what the request said.
func TestDPIVPNProfileComesFirst(t *testing.T) {
	srv, _, _ := testServer(t)
	fake := &fakeDPI{}
	srv.dpi = fake
	seedCurrent(t, srv.bundles, "v", true)
	a := &session{who: seat("alice", "S-1-5-21-a", 1), greeted: true}
	if err := srv.startDPI(a, vpnStart()); err != nil {
		t.Fatal(err)
	}
	ps := profiles(fake.args)
	// ps[0] holds the globals and the first profile: the line starts with them.
	f := srv.bundles.VPNFiles()
	first := ps[0]
	if !has(first, "--filter-tcp=443") || !has(first, "--filter-l7=tls") || !has(first, "--ipset="+f.NamedIPs) || !has(first, "--hostlist="+f.Names) {
		t.Fatalf("first profile %v", first)
	}
	second := ps[1]
	if !has(second, "--filter-tcp=8443") || !has(second, "--ipset="+f.AnyIPs) {
		t.Fatalf("second profile %v", second)
	}
	for _, x := range second {
		if strings.HasPrefix(x, "--hostlist=") {
			t.Errorf("the address-only profile has a hostlist: %v", second)
		}
	}
	if !has(ps[2], "--hostlist="+srv.bundles.RuntimeHostlist()) {
		t.Errorf("the site profile is not third: %v", ps[2])
	}
	line := strings.Join(fake.args, " ")
	if !strings.Contains(line, "8443") || !strings.Contains(line, "--wf-tcp-out=80,443,8443") {
		t.Errorf("capture does not take the servers' port: %s", line)
	}
	if strings.Contains(line, "203.0.113.7") {
		t.Errorf("a server the bypass works on is kept out of the capture: %s", line)
	}
	if !strings.Contains(line, "192.0.2.99") {
		t.Errorf("a server the bypass does not take is no longer kept out: %s", line)
	}
	for path, want := range map[string]string{f.NamedIPs: "203.0.113.7\n", f.Names: "www.example.com\n", f.AnyIPs: "198.51.100.2\n"} {
		got, err := os.ReadFile(path)
		if err != nil || string(got) != want {
			t.Errorf("%s = %q (%v), want %q", path, got, err, want)
		}
	}
	if st := srv.dpiStatus(); st.VPN != "split" || st.VPNTargets != 2 {
		t.Errorf("status %+v", st)
	}

	// Stopping takes the lists down with the engine.
	if err := srv.stopDPI(a); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{f.NamedIPs, f.Names, f.AnyIPs} {
		if _, err := os.Stat(p); err == nil {
			t.Errorf("%s outlived the engine", p)
		}
	}
	if s, n := srv.bundles.VPNState(); s.Strategy != "" || n != 0 {
		t.Errorf("VPN state after stop: %q %d", s, n)
	}
}

// The VPN servers alone are a start; neither sites nor servers is not.
func TestDPIVPNOnly(t *testing.T) {
	srv, _, _ := testServer(t)
	fake := &fakeDPI{}
	srv.dpi = fake
	seedCurrent(t, srv.bundles, "v", true)
	a := &session{who: seat("alice", "S-1-5-21-a", 1), greeted: true}
	req := vpnStart()
	req.Domains = nil
	if err := srv.startDPI(a, req); err != nil {
		t.Fatal(err)
	}
	if fake.preset != "vpn:split" || len(profiles(fake.args)) != 2 {
		t.Errorf("preset %q, profiles %v", fake.preset, profiles(fake.args))
	}
	// No domains: their list is gone, the servers' lists stay.
	if _, err := os.Stat(srv.bundles.RuntimeHostlist()); err == nil {
		t.Error("an empty domain list was left on disk")
	}
	if _, err := os.Stat(srv.bundles.VPNFiles().NamedIPs); err != nil {
		t.Error("removing the empty domain list took the VPN servers' list with it")
	}
	req.VPN = nil
	if err := srv.startDPI(a, req); err == nil {
		t.Error("started with neither sites nor VPN servers")
	}
}

// A strategy that widens itself, an unknown one, a bad server or no servers
// are refused before anything changes.
func TestDPIVPNBadInput(t *testing.T) {
	srv, _, _ := testServer(t)
	srv.dpi = &fakeDPI{}
	seedCurrent(t, srv.bundles, "v", true)
	a := &session{who: seat("alice", "S-1-5-21-a", 1), greeted: true}
	for name, mod := range map[string]func(r *api.Request){
		"widening strategy": func(r *api.Request) { r.VPN.Strategy = "wide" },
		"unknown strategy":  func(r *api.Request) { r.VPN.Strategy = "nope" },
		"bad address":       func(r *api.Request) { r.VPN.Targets[0].IP = "nope" },
		"bad port":          func(r *api.Request) { r.VPN.Targets[0].Port = 0 },
		"no servers":        func(r *api.Request) { r.VPN.Targets = nil },
	} {
		req := vpnStart()
		mod(req)
		if err := srv.startDPI(a, req); err == nil {
			t.Errorf("%s: started", name)
		}
	}
}

// A new list of servers reaches the running engine through its files, unless
// it needs a port, a kind of server or an address the start did not give it.
func TestDPIVPNTargetsUpdate(t *testing.T) {
	srv, _, _ := testServer(t)
	fake := &fakeDPI{}
	srv.dpi = fake
	seedCurrent(t, srv.bundles, "v", true)
	a := &session{who: seat("alice", "S-1-5-21-a", 1), greeted: true}
	if err := srv.startDPI(a, vpnStart()); err != nil {
		t.Fatal(err)
	}
	starts := fake.starts
	upd := func(ts ...api.DPIVPNTarget) error {
		return srv.updateDPIVPNTargets(a, &api.Request{VPN: &api.DPIVPN{Targets: ts}})
	}
	ok := []api.DPIVPNTarget{
		{IP: "203.0.113.8", Port: 443, SNI: "cdn.example.net"},
		{IP: "198.51.100.3", Port: 8443},
	}
	if err := upd(ok...); err != nil {
		t.Fatalf("an update within the start's ports: %v", err)
	}
	if fake.starts != starts {
		t.Error("the update restarted the engine")
	}
	if got, _ := os.ReadFile(srv.bundles.VPNFiles().Names); string(got) != "cdn.example.net\n" {
		t.Errorf("names file %q", got)
	}
	for name, ts := range map[string][]api.DPIVPNTarget{
		"a new port":           {{IP: "203.0.113.8", Port: 2053, SNI: "x.example.net"}, {IP: "198.51.100.3", Port: 8443}},
		"a kind gone":          {{IP: "203.0.113.8", Port: 443, SNI: "x.example.net"}},
		"a kept-out address":   {{IP: "192.0.2.99", Port: 443, SNI: "x.example.net"}, {IP: "198.51.100.3", Port: 8443}},
		"an address-only kind": {{IP: "198.51.100.3", Port: 8443}},
	} {
		if err := upd(ts...); !errors.Is(err, dpirun.ErrVPNRestart) {
			t.Errorf("%s: %v, want a restart", name, err)
		}
	}
	if err := upd(); err == nil || errors.Is(err, dpirun.ErrVPNRestart) {
		t.Errorf("an empty list: %v", err)
	}
	// Another seat may not.
	b := &session{who: seat("bob", "S-1-5-21-b", 2), greeted: true}
	if err := srv.updateDPIVPNTargets(b, &api.Request{VPN: &api.DPIVPN{Targets: ok}}); err == nil {
		t.Error("another seat changed the servers")
	}
}

func udpStart() *api.Request {
	req := vpnStart()
	req.VPN.QUIC, req.VPN.WireGuard = "quic", "wg"
	req.ServerIPs = append(req.ServerIPs, "203.0.113.9", "162.159.192.1")
	req.VPN.Targets = append(req.VPN.Targets,
		api.DPIVPNTarget{IP: "203.0.113.9", Port: 8443, Proto: api.VPNProtoQUIC, Ports: "20000-30000"},
		api.DPIVPNTarget{IP: "162.159.192.1", Port: 2408, Proto: api.VPNProtoWireGuard},
	)
	return req
}

// The UDP servers get a profile per kind after the TLS ones and before the
// sites, matched by address and ports with their kind's handshake as the
// payload filter. Their ports stay out of the capture by port; their
// handshakes are captured by shape, and nothing else of theirs is.
func TestDPIVPNUDPServers(t *testing.T) {
	srv, _, _ := testServer(t)
	fake := &fakeDPI{}
	srv.dpi = fake
	seedCurrent(t, srv.bundles, "v", true)
	a := &session{who: seat("alice", "S-1-5-21-a", 1), greeted: true}
	if err := srv.startDPI(a, udpStart()); err != nil {
		t.Fatal(err)
	}
	f := srv.bundles.VPNFiles()
	ps := profiles(fake.args)
	if len(ps) != 5 {
		t.Fatalf("profiles %v", ps)
	}
	quic, wg := ps[2], ps[3]
	if !has(quic, "--filter-udp=8443,20000-30000") || !has(quic, "--payload=quic_initial") || !has(quic, "--ipset="+f.QUICIPs) {
		t.Errorf("QUIC profile %v", quic)
	}
	if !has(wg, "--filter-udp=2408") || !has(wg, "--payload=wireguard_initiation,unknown") || !has(wg, "--ipset="+f.WireGuardIPs) {
		t.Errorf("WireGuard profile %v", wg)
	}
	for _, p := range [][]string{quic, wg} {
		for _, x := range p {
			if strings.HasPrefix(x, "--filter-l7") || strings.HasPrefix(x, "--hostlist") {
				t.Errorf("a UDP profile waits for a name it will never see: %v", p)
			}
		}
	}
	if !has(ps[4], "--hostlist="+srv.bundles.RuntimeHostlist()) {
		t.Errorf("the site profile is not last: %v", ps[4])
	}
	var udpOut, part, filter string
	for _, x := range fake.args {
		switch {
		case strings.HasPrefix(x, "--wf-udp-out="):
			udpOut = x
		case strings.HasPrefix(x, "--wf-raw-part=") && strings.Contains(x, "udp.PayloadLength=148"):
			part = x
		case strings.HasPrefix(x, "--wf-raw-filter="):
			filter = x
		}
	}
	if udpOut != "--wf-udp-out=443" {
		t.Errorf("the capture by port took the UDP servers' ports: %s", udpOut)
	}
	if !strings.Contains(part, "ip.DstAddr=203.0.113.9") || !strings.Contains(part, "ip.DstAddr=162.159.192.1") {
		t.Errorf("the handshakes' capture: %q", part)
	}
	if !strings.Contains(filter, "ip.DstAddr=192.0.2.99") || !strings.Contains(filter, "(udp and (ip.DstAddr=203.0.113.9 or ip.SrcAddr=203.0.113.9 or ip.DstAddr=162.159.192.1 or ip.SrcAddr=162.159.192.1)) ? (outbound and") {
		t.Errorf("the filter: %s", filter)
	}
	for path, want := range map[string]string{f.QUICIPs: "203.0.113.9\n", f.WireGuardIPs: "162.159.192.1\n"} {
		if got, err := os.ReadFile(path); err != nil || string(got) != want {
			t.Errorf("%s = %q (%v), want %q", path, got, err, want)
		}
	}
	if st := srv.dpiStatus(); st.VPN != "split" || st.VPNQUIC != "quic" || st.VPNWireGuard != "wg" || st.VPNTargets != 4 {
		t.Errorf("status %+v", st)
	}

	// Only UDP servers: their profiles alone are a start.
	only := udpStart()
	only.Domains, only.VPN.Strategy = nil, ""
	only.VPN.Targets = only.VPN.Targets[2:]
	if err := srv.startDPI(a, only); err != nil {
		t.Fatal(err)
	}
	if fake.preset != "vpn:quic+wg" || len(profiles(fake.args)) != 2 {
		t.Errorf("preset %q, profiles %v", fake.preset, profiles(fake.args))
	}
	if _, err := os.Stat(f.NamedIPs); err == nil {
		t.Error("the TLS servers' list outlived a start without them")
	}

	if err := srv.stopDPI(a); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{f.QUICIPs, f.WireGuardIPs} {
		if _, err := os.Stat(p); err == nil {
			t.Errorf("%s outlived the engine", p)
		}
	}
}

// A UDP server without a strategy of its kind, a strategy of the wrong kind,
// one that would act on every packet, and a UDP server with a name are refused.
func TestDPIVPNUDPBadInput(t *testing.T) {
	srv, _, _ := testServer(t)
	srv.dpi = &fakeDPI{}
	seedCurrent(t, srv.bundles, "v", true)
	a := &session{who: seat("alice", "S-1-5-21-a", 1), greeted: true}
	for name, mod := range map[string]func(r *api.Request){
		"no QUIC strategy":        func(r *api.Request) { r.VPN.QUIC = "" },
		"no WireGuard strategy":   func(r *api.Request) { r.VPN.WireGuard = "" },
		"a QUIC strategy for TLS": func(r *api.Request) { r.VPN.Strategy = "quic" },
		"a TLS strategy for QUIC": func(r *api.Request) { r.VPN.QUIC = "split" },
		"WireGuard for QUIC":      func(r *api.Request) { r.VPN.QUIC = "wg" },
		"every packet":            func(r *api.Request) { r.VPN.QUIC = "udpall" },
		"a UDP server with a name": func(r *api.Request) {
			r.VPN.Targets[2].SNI = "vpn.example.com"
		},
		"an unknown kind": func(r *api.Request) { r.VPN.Targets[3].Proto = "openvpn" },
	} {
		req := udpStart()
		mod(req)
		if err := srv.startDPI(a, req); err == nil {
			t.Errorf("%s: started", name)
		}
	}
}

// The UDP servers' addresses are in the capture itself, so a new set of them
// needs a new start; the same set on covered ports does not.
func TestDPIVPNUDPTargetsUpdate(t *testing.T) {
	srv, _, _ := testServer(t)
	fake := &fakeDPI{}
	srv.dpi = fake
	seedCurrent(t, srv.bundles, "v", true)
	a := &session{who: seat("alice", "S-1-5-21-a", 1), greeted: true}
	req := udpStart()
	if err := srv.startDPI(a, req); err != nil {
		t.Fatal(err)
	}
	starts := fake.starts
	upd := func(ts ...api.DPIVPNTarget) error {
		return srv.updateDPIVPNTargets(a, &api.Request{VPN: &api.DPIVPN{Targets: ts}})
	}
	same := append([]api.DPIVPNTarget{}, req.VPN.Targets...)
	same[2].Ports = "25000-26000" // inside the start's range
	if err := upd(same...); err != nil {
		t.Fatalf("the same UDP servers on covered ports: %v", err)
	}
	if fake.starts != starts {
		t.Error("the update restarted the engine")
	}
	for name, mod := range map[string]func(ts []api.DPIVPNTarget) []api.DPIVPNTarget{
		"a new UDP address":  func(ts []api.DPIVPNTarget) []api.DPIVPNTarget { ts[3].IP = "162.159.192.2"; return ts },
		"a UDP server gone":  func(ts []api.DPIVPNTarget) []api.DPIVPNTarget { return ts[:3] },
		"a new UDP port":     func(ts []api.DPIVPNTarget) []api.DPIVPNTarget { ts[3].Port = 51820; return ts },
		"a hop range beyond": func(ts []api.DPIVPNTarget) []api.DPIVPNTarget { ts[2].Ports = "20000-40000"; return ts },
	} {
		ts := mod(append([]api.DPIVPNTarget{}, req.VPN.Targets...))
		if err := upd(ts...); !errors.Is(err, dpirun.ErrVPNRestart) {
			t.Errorf("%s: %v, want a restart", name, err)
		}
	}
}
