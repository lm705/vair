package zapret

import (
	"net/netip"
	"strings"
	"testing"

	"vair/helper/api"
)

// A VPN strategy is the desync alone: what it applies to is the service's to
// say, so a filter, a list or a second profile in its file is refused.
func TestParseVPNStrategy(t *testing.T) {
	args, blobs, err := ParseVPNStrategy([]byte("# a strategy\n--blob=pat:0x1603\n--payload=tls_client_hello\n"+
		"--lua-desync=fake:blob=pat:tcp_md5\n--lua-desync=multisplit:pos=1,midsld\n"), "")
	if err != nil {
		t.Fatal(err)
	}
	if len(blobs) != 1 || blobs[0] != "--blob=pat:0x1603" {
		t.Errorf("blobs %v", blobs)
	}
	if len(args) != 3 || args[0] != "--payload=tls_client_hello" {
		t.Errorf("args %v", args)
	}
	for _, bad := range []string{
		"--filter-tcp=443 --lua-desync=fake",
		"--hostlist=lists/x.txt --lua-desync=fake",
		"--ipset=lists/x.txt --lua-desync=fake",
		"--lua-desync=fake --new --lua-desync=multisplit",
		"--wf-tcp-out=443 --lua-desync=fake",
		"--lua-init=@lua/x.lua --lua-desync=fake",
		"--payload=tls_client_hello",             // no desync at all
		"--lua-desync=fake:blob=undeclared_blob", // a blob nobody declares
	} {
		if _, _, err := ParseVPNStrategy([]byte(bad), api.VPNProtoTLS); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
}

// A strategy acts only on its kind's handshake: a --payload of its own may
// narrow the one the service puts in front, never widen it to the tunnel's
// data ("all", "known", "unknown" where it is not the handshake, an inversion,
// another protocol's payload).
func TestParseVPNStrategyPayloadGate(t *testing.T) {
	for _, c := range []struct {
		kind, payload string
		ok            bool
	}{
		{api.VPNProtoTLS, "tls_client_hello", true},
		{api.VPNProtoTLS, "all", false},
		{api.VPNProtoTLS, "known", false},
		{api.VPNProtoTLS, "tls_client_hello,unknown", false},
		{api.VPNProtoTLS, "quic_initial", false},
		{api.VPNProtoQUIC, "quic_initial", true},
		{api.VPNProtoQUIC, "all", false},
		{api.VPNProtoQUIC, "unknown", false},
		{api.VPNProtoQUIC, "~quic_initial", false},
		{api.VPNProtoQUIC, "tls_client_hello", false},
		{api.VPNProtoWireGuard, "wireguard_initiation", true},
		{api.VPNProtoWireGuard, "wireguard_initiation,unknown", true}, // WARP's initiation
		{api.VPNProtoWireGuard, "wireguard_keepalive", false},
		{api.VPNProtoWireGuard, "known", false},
		{api.VPNProtoWireGuard, "", false},
	} {
		_, _, err := ParseVPNStrategy([]byte("--payload="+c.payload+"\n--lua-desync=fake:blob=fake_default_quic:repeats=6\n"), c.kind)
		if (err == nil) != c.ok {
			t.Errorf("%s strategy with --payload=%s: err %v, want ok=%v", c.kind, c.payload, err, c.ok)
		}
	}
	if _, _, err := ParseVPNStrategy([]byte("--lua-desync=fake\n"), "openvpn"); err == nil {
		t.Error("accepted a strategy for an unknown kind of server")
	}
}

// The servers are checked, not trimmed: a bad one fails the whole list.
func TestCleanVPNTargets(t *testing.T) {
	got, err := CleanVPNTargets([]api.DPIVPNTarget{
		{IP: "203.0.113.7", Port: 443, SNI: "WWW.Example.COM"},
		{IP: "203.0.113.7", Port: 443, SNI: "www.example.com"}, // the same, once cleaned
		{IP: "::ffff:198.51.100.2", Port: 8443, SNI: "198.51.100.2"},
		{IP: "2001:db8::1", Port: 2053},
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 3 {
		t.Fatalf("targets %+v", got)
	}
	for _, g := range got {
		if g.IP.Is4In6() {
			t.Errorf("a mapped address kept its mapping: %v", g.IP)
		}
		if g.IP.String() == "198.51.100.2" && g.SNI != "" {
			t.Errorf("an address written as the server name became a name: %q", g.SNI)
		}
		if g.IP.String() == "203.0.113.7" && g.SNI != "www.example.com" {
			t.Errorf("name %q", g.SNI)
		}
	}
	for _, bad := range []api.DPIVPNTarget{
		{IP: "not-an-ip", Port: 443},
		{IP: "127.0.0.1", Port: 443},
		{IP: "0.0.0.0", Port: 443},
		{IP: "203.0.113.7", Port: 0},
		{IP: "203.0.113.7", Port: 70000},
		{IP: "203.0.113.7", Port: 443, SNI: "bad name with spaces"},
	} {
		if _, err := CleanVPNTargets([]api.DPIVPNTarget{bad}); err == nil {
			t.Errorf("accepted %+v", bad)
		}
	}
	if _, err := CleanVPNTargets(make([]api.DPIVPNTarget, api.MaxVPNTargets+1)); err == nil {
		t.Error("accepted a list over the limit")
	}
}

// A UDP server is matched by address and ports alone; its further ports are
// read strictly, and the UDP servers are capped, since their addresses go into
// the capture itself.
func TestCleanVPNTargetsUDP(t *testing.T) {
	got, err := CleanVPNTargets([]api.DPIVPNTarget{
		{IP: "203.0.113.9", Port: 443, Proto: api.VPNProtoQUIC, Ports: "20000-30000, 443,25000-35000"},
		{IP: "203.0.113.9", Port: 443, Proto: api.VPNProtoQUIC, Ports: "20000-35000"}, // the same, merged
		{IP: "162.159.192.1", Port: 2408, Proto: api.VPNProtoWireGuard},
		{IP: "203.0.113.9", Port: 443, SNI: "vpn.example.com"}, // a TLS server on the same address
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 3 {
		t.Fatalf("targets %+v", got)
	}
	kinds := map[string]VPNTarget{}
	for _, g := range got {
		kinds[g.Kind] = g
	}
	if q := kinds[api.VPNProtoQUIC]; PortList(q.AllPorts()) != "443,20000-35000" {
		t.Errorf("QUIC server's ports %s", PortList(q.AllPorts()))
	}
	if w := kinds[api.VPNProtoWireGuard]; w.Port != 2408 || len(w.Ports) != 0 {
		t.Errorf("WireGuard server %+v", w)
	}
	if tls := kinds[api.VPNProtoTLS]; tls.SNI != "vpn.example.com" {
		t.Errorf("TLS server %+v", tls)
	}
	for _, bad := range []api.DPIVPNTarget{
		{IP: "203.0.113.9", Port: 443, Proto: "openvpn"},
		{IP: "203.0.113.9", Port: 443, Proto: api.VPNProtoQUIC, SNI: "vpn.example.com"},
		{IP: "203.0.113.9", Port: 443, Ports: "20000-30000"}, // a TLS server does not hop
		{IP: "203.0.113.9", Port: 443, Proto: api.VPNProtoQUIC, Ports: "30000-20000"},
		{IP: "203.0.113.9", Port: 443, Proto: api.VPNProtoQUIC, Ports: "20000-70000"},
		{IP: "203.0.113.9", Port: 443, Proto: api.VPNProtoQUIC, Ports: "20000-30000,abc"},
		{IP: "203.0.113.9", Port: 443, Proto: api.VPNProtoQUIC, Ports: strings.Repeat("1,", api.MaxVPNPortRanges) + "2"},
	} {
		if _, err := CleanVPNTargets([]api.DPIVPNTarget{bad}); err == nil {
			t.Errorf("accepted %+v", bad)
		}
	}
	var many []api.DPIVPNTarget
	for i := 0; i <= api.MaxVPNUDPServers; i++ {
		many = append(many, api.DPIVPNTarget{IP: netip.AddrFrom4([4]byte{203, 0, 113, byte(i + 1)}).String(), Port: 51820, Proto: api.VPNProtoWireGuard})
	}
	if _, err := CleanVPNTargets(many); err == nil {
		t.Errorf("accepted %d UDP servers, over the %d limit", len(many), api.MaxVPNUDPServers)
	}
	if _, err := CleanVPNTargets(many[:api.MaxVPNUDPServers]); err != nil {
		t.Errorf("refused %d UDP servers: %v", api.MaxVPNUDPServers, err)
	}
}

// Servers with a name are matched by address AND name, those without by
// address alone; a kind with no servers gets no profile, because an empty list
// file is no filter at all to the engine.
func TestVPNGroups(t *testing.T) {
	ts, err := CleanVPNTargets([]api.DPIVPNTarget{
		{IP: "203.0.113.7", Port: 443, SNI: "www.example.com"},
		{IP: "203.0.113.8", Port: 8443, SNI: "cdn.example.net"},
		{IP: "198.51.100.2", Port: 2053},
	})
	if err != nil {
		t.Fatal(err)
	}
	c := SplitVPNTargets(ts)
	f := VPNFiles{NamedIPs: "/r/named-ip", Names: "/r/names", AnyIPs: "/r/ip"}
	strategy := VPNStrategies{TLS: []string{"--payload=tls_client_hello", "--lua-desync=multisplit:pos=1"}}
	gs := VPNGroups(strategy, c, f)
	if len(gs) != 2 {
		t.Fatalf("groups %+v", gs)
	}
	named, any := gs[0], gs[1]
	if named.Args[0] != "--filter-tcp=443,8443" || named.Args[1] != "--filter-l7=tls" || named.Args[2] != "--payload=tls_client_hello" ||
		len(named.Ipsets) != 1 || named.Ipsets[0] != f.NamedIPs || len(named.Hostlists) != 1 || named.Hostlists[0] != f.Names {
		t.Errorf("named group %+v", named)
	}
	if any.Args[0] != "--filter-tcp=2053" || len(any.Hostlists) != 0 || any.Ipsets[0] != f.AnyIPs {
		t.Errorf("address-only group %+v", any)
	}
	// The VPN servers' bypass on its own — no site preset after it: its profile
	// ends on its own --new. It used to be refused as "no profile".
	alone, err := BuildWinwsArgs(Command{Plan: Plan{Groups: gs[:1]}})
	if err != nil {
		t.Fatalf("the VPN profile alone was refused: %v", err)
	}
	if !strings.Contains(strings.Join(alone, " "), "--lua-desync=multisplit:pos=1") {
		t.Errorf("the VPN profile alone lost its strategy: %v", alone)
	}
	if _, err := BuildNfqwsArgs(NfqwsCommand{Plan: Plan{Groups: gs[:1]}, QueueNum: 200}); err != nil {
		t.Errorf("nfqws2: the VPN profile alone was refused: %v", err)
	}

	// Only named servers: one group, no address-only file referenced.
	only := SplitVPNTargets(ts[:0])
	if g := VPNGroups(strategy, only, f); len(g) != 0 {
		t.Errorf("groups with no servers: %+v", g)
	}
	// Servers with no strategy for their kind: no profile either.
	if g := VPNGroups(VPNStrategies{QUIC: []string{"--lua-desync=fake"}}, c, f); len(g) != 0 {
		t.Errorf("TLS groups without a TLS strategy: %+v", g)
	}

	// The command line: the VPN profiles first, each on its own, then the site
	// profile; the capture takes the servers' ports.
	plan := Plan{Groups: append(gs, Group{Args: []string{"--filter-tcp=443", "--lua-desync=fake", "--new"}, Hostlists: []string{"lists/sites.txt"}})}
	args, err := BuildWinwsArgs(Command{Plan: plan})
	if err != nil {
		t.Fatal(err)
	}
	line := strings.Join(args, " ")
	first := strings.Index(line, "--filter-tcp=443,8443")
	site := strings.Index(line, "--hostlist=lists/sites.txt")
	if first < 0 || site < 0 || first > site {
		t.Fatalf("the VPN profile is not first: %s", line)
	}
	if !strings.Contains(line, "--wf-tcp-out=80,443,2053,8443") {
		t.Errorf("capture does not take the servers' ports: %s", line)
	}
	if strings.Count(line, "--new") < 2 {
		t.Errorf("the profiles run together: %s", line)
	}
}

// The UDP servers get a profile per kind, by address and ports from the first
// packet, with the kind's handshake as the payload filter in front of the
// strategy — and their ports stay out of the capture by port, which would take
// the tunnel's every packet: the service captures their handshakes by shape.
func TestVPNGroupsUDP(t *testing.T) {
	ts, err := CleanVPNTargets([]api.DPIVPNTarget{
		{IP: "203.0.113.7", Port: 443, SNI: "www.example.com"},
		{IP: "203.0.113.9", Port: 8443, Proto: api.VPNProtoQUIC, Ports: "20000-30000"},
		{IP: "203.0.113.10", Port: 4443, Proto: api.VPNProtoQUIC},
		{IP: "162.159.192.1", Port: 2408, Proto: api.VPNProtoWireGuard},
		{IP: "2001:db8::5", Port: 51820, Proto: api.VPNProtoWireGuard},
	})
	if err != nil {
		t.Fatal(err)
	}
	c := SplitVPNTargets(ts)
	if got := c.Kinds(); strings.Join(got, ",") != "tls,quic,wireguard" {
		t.Errorf("kinds %v", got)
	}
	if len(c.UDPAddrs()) != 4 || PortList(c.UDPPorts()) != "2408,4443,8443,20000-30000,51820" {
		t.Errorf("UDP servers %v on %s", c.UDPAddrs(), PortList(c.UDPPorts()))
	}
	f := VPNFiles{NamedIPs: "/r/named-ip", Names: "/r/names", AnyIPs: "/r/ip", QUICIPs: "/r/quic-ip", WireGuardIPs: "/r/wg-ip"}
	s := VPNStrategies{
		TLS:       []string{"--payload=tls_client_hello", "--lua-desync=multisplit:pos=1"},
		QUIC:      []string{"--lua-desync=fake:blob=fake_default_quic:repeats=6"},
		WireGuard: []string{"--lua-desync=fake:blob=fake_default_quic:repeats=6:payload=wireguard_initiation,unknown"},
	}
	gs := VPNGroups(s, c, f)
	if len(gs) != 3 {
		t.Fatalf("groups %+v", gs)
	}
	quic, wg := gs[1], gs[2]
	if strings.Join(quic.Args, " ") != "--filter-udp=4443,8443,20000-30000 --payload=quic_initial --lua-desync=fake:blob=fake_default_quic:repeats=6 --new" ||
		!quic.ByHandshake || len(quic.Ipsets) != 1 || quic.Ipsets[0] != f.QUICIPs || len(quic.Hostlists) != 0 {
		t.Errorf("QUIC group %+v", quic)
	}
	if !strings.HasPrefix(strings.Join(wg.Args, " "), "--filter-udp=2408,51820 --payload=wireguard_initiation,unknown --lua-desync=") ||
		!wg.ByHandshake || wg.Ipsets[0] != f.WireGuardIPs {
		t.Errorf("WireGuard group %+v", wg)
	}
	if gs[0].ByHandshake {
		t.Error("the TLS group is captured by its handshake's shape")
	}

	plan := Plan{Groups: append(gs, Group{Args: []string{"--filter-udp=50000-50100", "--lua-desync=fake", "--new"}})}
	args, err := BuildWinwsArgs(Command{Plan: plan, Handshakes: "outbound and udp and (ip.DstAddr=203.0.113.9) and (udp.PayloadLength=148)"})
	if err != nil {
		t.Fatal(err)
	}
	line := strings.Join(args, " ")
	if !strings.Contains(line, "--wf-udp-out=443,50000-50100 ") {
		t.Errorf("the capture by port took the UDP servers' ports: %s", line)
	}
	if !strings.Contains(line, "--wf-raw-part=outbound and udp and (ip.DstAddr=203.0.113.9)") {
		t.Errorf("the handshakes' capture is missing: %s", line)
	}
	if !strings.Contains(line, "--ipset=/r/quic-ip") || !strings.Contains(line, "--ipset=/r/wg-ip") {
		t.Errorf("the UDP profiles lost their lists: %s", line)
	}
	tcp, udp := PlanCapturePorts(plan)
	if PortList(tcp) != "80,443" || PortList(udp) != "443,50000-50100" {
		t.Errorf("PlanCapturePorts = %s / %s", PortList(tcp), PortList(udp))
	}
	if _, err := BuildNfqwsArgs(NfqwsCommand{Plan: plan, QueueNum: 200}); err != nil {
		t.Errorf("nfqws2: %v", err)
	}
}

func TestPortsCovered(t *testing.T) {
	have := Ports(443, 8443)
	if !PortsCovered(Ports(443), have) || PortsCovered(Ports(443, 2053), have) {
		t.Error("PortsCovered")
	}
	if !PortsCovered(nil, have) {
		t.Error("nothing wanted is covered")
	}
}
