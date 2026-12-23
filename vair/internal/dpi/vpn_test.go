package dpi

import (
	"fmt"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"vair/helper/api"
	"vair/helper/zapret"

	"vair/internal/link"
)

// withEmptyVPNTargets runs a test on a list of its own.
func withEmptyVPNTargets(t *testing.T) {
	t.Helper()
	vpnList.Lock()
	used, sent, conn, gen, applied := vpnList.used, vpnList.sent, vpnList.conn, vpnList.gen, vpnList.applied
	vpnList.used, vpnList.sent, vpnList.conn = map[api.DPIVPNTarget]uint64{}, nil, api.DPIVPNTarget{}
	vpnList.Unlock()
	t.Cleanup(func() {
		vpnList.Lock()
		vpnList.used, vpnList.sent, vpnList.conn, vpnList.gen, vpnList.applied = used, sent, conn, gen, applied
		vpnList.Unlock()
	})
}

const vlessUUID = "11111111-2222-3333-4444-555555555555"

// Which servers the bypass takes: a TLS or REALITY handshake, by the address
// the connection dials and the name it carries.
func TestVPNTargetOf(t *testing.T) {
	for _, c := range []struct {
		raw  string
		ok   bool
		want api.DPIVPNTarget
	}{
		{"vless://" + vlessUUID + "@203.0.113.7:443?security=reality&sni=www.Example.com&pbk=AAAA&sid=ab&type=tcp#r", true,
			api.DPIVPNTarget{IP: "203.0.113.7", Port: 443, SNI: "www.example.com"}},
		{"vless://" + vlessUUID + "@203.0.113.8:8443?security=tls&sni=203.0.113.8&type=ws#ip-sni", true,
			api.DPIVPNTarget{IP: "203.0.113.8", Port: 8443}},
		{"vless://" + vlessUUID + "@203.0.113.9:80?security=none&type=tcp#plain", false, api.DPIVPNTarget{}},
		{"trojan://pw@203.0.113.10:443#trojan", true, api.DPIVPNTarget{IP: "203.0.113.10", Port: 443}},
		{"anytls://pw@203.0.113.14:443/?sni=srv.example.com#anytls", true, api.DPIVPNTarget{IP: "203.0.113.14", Port: 443, SNI: "srv.example.com"}},
		{"ss://YWVzLTI1Ni1nY206cHc@203.0.113.11:8388#ss", false, api.DPIVPNTarget{}},
		// Lines a subscription may have, for which the service would refuse the
		// servers of every other one: a notice at no server, and a name no
		// hostlist can match, which leaves the address.
		{"vless://" + vlessUUID + "@127.0.0.1:443?security=tls&sni=a.example&type=tcp#expires in 3 days", false, api.DPIVPNTarget{}},
		{"trojan://pw@0.0.0.0:443?sni=a.example#notice", false, api.DPIVPNTarget{}},
		{"trojan://pw@203.0.113.12:443?sni=localhost#not a site", true, api.DPIVPNTarget{IP: "203.0.113.12", Port: 443}},
		{"vless://" + vlessUUID + "@203.0.113.13:443?security=tls&sni=a.example,b.example&type=ws#two names", true,
			api.DPIVPNTarget{IP: "203.0.113.13", Port: 443}},
		// A name, not yet resolved: no address to match.
		{"vless://" + vlessUUID + "@vpn.example.com:443?security=tls&sni=vpn.example.com&type=tcp#name", false, api.DPIVPNTarget{}},
	} {
		n, err := link.ParseNode(c.raw)
		if err != nil {
			t.Fatalf("%s: %v", c.raw, err)
		}
		got, ok := vpnTargetOf(n)
		if ok != c.ok || got != c.want {
			t.Errorf("%s: %+v %v, want %+v %v", n.Name, got, ok, c.want, c.ok)
		}
	}
	// The named one is taken once resolved — so a lookup is made only for it.
	n, _ := link.ParseNode("vless://" + vlessUUID + "@vpn.example.com:443?security=tls&sni=vpn.example.com&type=tcp#name")
	if _, ok := vpnTargetBeforeResolve(n); !ok {
		t.Error("a TLS server behind a name is not taken once resolved")
	}
	ss, _ := link.ParseNode("ss://YWVzLTI1Ni1nY206cHc@vpn.example.com:8388#ss")
	if _, ok := vpnTargetBeforeResolve(ss); ok {
		t.Error("a Shadowsocks server would be looked up for the bypass")
	}
}

// The list: fresh servers bump the generation, a known one does not, and the
// list keeps the most recently used within its bound.
func TestVPNTargetList(t *testing.T) {
	withEmptyVPNTargets(t)
	a := api.DPIVPNTarget{IP: "203.0.113.7", Port: 443, SNI: "a.example"}
	b := api.DPIVPNTarget{IP: "203.0.113.8", Port: 443}
	if !noteVPNTargets(a) || !noteVPNTargets(b) {
		t.Fatal("new servers were not fresh")
	}
	if noteVPNTargets(a) {
		t.Error("a known server was fresh again")
	}
	tls := vpnKinds{TLS: "s"}
	if l := vpnTargetList(tls); len(l) != 2 || l[0] != a {
		t.Errorf("list %v, want the most recent first", l)
	}
	setVPNSent(vpnTargetList(tls))
	if !vpnTargetSent("203.0.113.8") || vpnTargetSent("192.0.2.1") {
		t.Error("vpnTargetSent")
	}
	for i := 0; i < vpnTargetsMax+10; i++ {
		noteVPNTargets(api.DPIVPNTarget{IP: fmt.Sprintf("10.%d.%d.1", i/250, i%250), Port: 443})
	}
	vpnList.Lock()
	n := len(vpnList.used)
	_, kept := vpnList.used[a]
	vpnList.Unlock()
	if n != vpnTargetsMax {
		t.Errorf("%d targets kept, want %d", n, vpnTargetsMax)
	}
	if kept {
		t.Error("the least recently used server was kept past the bound")
	}
}

// A start carries the VPN half only with the switch on, a strategy the sets
// offer and at least one server.
func TestPlanVPNRequest(t *testing.T) {
	withEmptyVPNTargets(t)
	withSettings(t, func(s *Settings) { s.VPN, s.VPNStrategy = false, "gone" })
	m := api.DPIManifest{VPN: []api.DPIItem{{ID: "first"}, {ID: "second"}}}

	noteVPNTargets(api.DPIVPNTarget{IP: "203.0.113.7", Port: 443})
	if r, _, _ := planVPNRequest(m); r != nil {
		t.Error("a VPN half with the switch off")
	}
	withSettings(t, func(s *Settings) { s.VPN = true })
	if r, _, _ := planVPNRequest(m); r == nil || r.Strategy != "first" || len(r.Targets) != 1 {
		t.Errorf("request %+v: want the first strategy for a gone one, with the server", r)
	}
	if r, _, _ := planVPNRequest(api.DPIManifest{}); r != nil {
		t.Error("a VPN half from sets with no strategy")
	}
	if got := reconcileVPNStrategy("second", m); got != "second" {
		t.Errorf("reconcile kept %q", got)
	}
}

// A wait for the engine to take the list ends when the apply loop has run,
// whatever the engine is doing — not after the whole wait.
func TestWaitVPNAppliedDoesNotHang(t *testing.T) {
	withEmptyVPNTargets(t)
	bypass.Lock()
	saved := bypass.run
	bypass.run = engineRun{}
	bypass.Unlock()
	t.Cleanup(func() { bypass.Lock(); bypass.run = saved; bypass.Unlock() })
	noteVPNTargets(api.DPIVPNTarget{IP: "203.0.113.9", Port: 443})
	start := time.Now()
	waitVPNApplied(5 * time.Second)
	if d := time.Since(start); d > 2*time.Second {
		t.Errorf("waited %v with no engine running", d)
	}
	vpnList.Lock()
	ok := vpnList.applied >= vpnList.gen
	vpnList.Unlock()
	if !ok {
		t.Error("the loop did not mark the list as taken")
	}
}

// The session panel says what the engine runs for the VPN server, and why not
// when it is switched on.
func TestVPNBypassRow(t *testing.T) {
	withRunning(t, nil)
	withEmptyVPNTargets(t)
	connect := func(raw string) {
		n := mustNode(t, raw)
		EnsureConnServer(n)
		if tg, ok := vpnTargetOf(n); ok {
			setVPNSent([]api.DPIVPNTarget{tg})
		}
	}
	type row struct{ Value, Note string }
	set := func(on bool, run engineRun) row {
		withSettings(t, func(s *Settings) { s.VPN = on })
		bypass.Lock()
		bypass.run = run
		bypass.Unlock()
		strategy, note := ServerBypass()
		return row{strategy, note}
	}
	connect("trojan://pw@203.0.113.10:443")
	if r := set(false, engineRun{}); r.Value != "" || r.Note != "" {
		t.Errorf("off: %+v", r)
	}
	if r := set(true, engineRun{}); r.Value != "" || r.Note != vpnNoteEngineOff {
		t.Errorf("on, engine off: %+v", r)
	}
	kinds := vpnKinds{TLS: "golden-1", WireGuard: "wg-1"}
	running := engineRun{on: true, vpn: kinds, vpnWant: kinds}
	if r := set(true, running); r.Value != "golden-1" || r.Note != "" {
		t.Errorf("a TLS server: %+v", r)
	}
	// Each server by its own kind: the row said "golden-1" of any.
	connect("wireguard://cHJpdmF0ZWtleXByaXZhdGVrZXlwcml2YXRla2V5MDA%3D@203.0.113.11:2408?publickey=cHVibGlja2V5cHVibGlja2V5cHVibGlja2V5cHViMDA%3D&address=172.16.0.2%2F32")
	if r := set(true, running); r.Value != "wg-1" {
		t.Errorf("a WireGuard server: %+v", r)
	}
	connect("hysteria2://pw@203.0.113.12:443")
	if r := set(true, running); r.Value != "" || r.Note != vpnNoteNoStrategy {
		t.Errorf("a QUIC server with its switch off: %+v", r)
	}
	connect("ss://YWVzLTI1Ni1nY206cHc@203.0.113.13:8388")
	if r := set(true, running); r.Value != "" || r.Note != vpnNoteNoHandshake {
		t.Errorf("a Shadowsocks server: %+v", r)
	}
	connect("trojan://pw@203.0.113.14:443")
	setVPNSent(nil)
	if r := set(true, running); r.Value != "" || r.Note != vpnNoteNotTaken {
		t.Errorf("a server the engine did not take: %+v", r)
	}
}

// The UDP servers: QUIC (Hysteria2, Hysteria over UDP, TUIC) by address and
// the ports they hop between, WireGuard (WARP too) by address and port; not
// with obfuscation, which leaves no handshake to recognise.
func TestVPNTargetOfUDP(t *testing.T) {
	q := api.VPNProtoQUIC
	for _, c := range []struct {
		raw  string
		ok   bool
		want api.DPIVPNTarget
	}{
		{"hysteria2://pw@203.0.113.20:443?sni=h.example#h2", true,
			api.DPIVPNTarget{IP: "203.0.113.20", Port: 443, Proto: q}},
		{"hysteria2://pw@203.0.113.21:443?sni=h.example&mport=20000-30000,443,25000:35000#hop", true,
			api.DPIVPNTarget{IP: "203.0.113.21", Port: 443, Proto: q, Ports: "20000-35000"}},
		{"hysteria2://pw@203.0.113.22:443?obfs=salamander&obfs-password=x#salamander", false, api.DPIVPNTarget{}},
		{"hysteria://203.0.113.23:8443?auth=a&upmbps=10&downmbps=50#h1", true,
			api.DPIVPNTarget{IP: "203.0.113.23", Port: 8443, Proto: q}},
		{"hysteria://203.0.113.24:8443?auth=a&upmbps=10&downmbps=50&obfs=xplus&obfsParam=k#xplus", false, api.DPIVPNTarget{}},
		{"tuic://" + vlessUUID + ":pw@[2001:db8::5]:443?sni=t.example&alpn=h3#tuic", true,
			api.DPIVPNTarget{IP: "2001:db8::5", Port: 443, Proto: q}},
		{"wireguard://cHJpdmF0ZWtleXByaXZhdGVrZXlwcml2YXRla2V5MDA%3D@162.159.192.1:2408?publickey=cHVibGlja2V5cHVibGlja2V5cHVibGlja2V5cHViMDA%3D&address=172.16.0.2%2F32&reserved=1,2,3#warp", true,
			api.DPIVPNTarget{IP: "162.159.192.1", Port: 2408, Proto: api.VPNProtoWireGuard}},
	} {
		n, err := link.ParseNode(c.raw)
		if err != nil {
			t.Fatalf("%s: %v", c.raw, err)
		}
		got, ok := vpnTargetOf(n)
		if ok != c.ok || got != c.want {
			t.Errorf("%s: %+v %v, want %+v %v", n.Name, got, ok, c.want, c.ok)
		}
	}
	n, _ := link.ParseNode("hysteria2://pw@hy.example.com:443?sni=hy.example.com#name")
	if tg, ok := vpnTargetBeforeResolve(n); !ok || tg.Proto != q {
		t.Error("a Hysteria2 server behind a name is not taken once resolved")
	}
}

// Hop ports as the helper takes them: merged, the server's own port left out
// when it stands alone, at most api.MaxVPNPortRanges entries.
func TestVPNHopPorts(t *testing.T) {
	for _, c := range []struct {
		spec string
		port int
		want string
	}{
		{"", 443, ""},
		{"443", 443, ""},
		{"20000-30000,443", 443, "20000-30000"},
		{"25000:35000, 20000-30000,5,bad,0-3,70000", 443, "5,20000-35000"},
		{"442,443,444", 443, "442-444"},
	} {
		if got := vpnHopPorts(c.spec, c.port); got != c.want {
			t.Errorf("vpnHopPorts(%q, %d) = %q, want %q", c.spec, c.port, got, c.want)
		}
	}
	var many []string
	for i := 0; i < api.MaxVPNPortRanges+5; i++ {
		many = append(many, fmt.Sprint(1000+2*i))
	}
	if got := vpnHopPorts(strings.Join(many, ","), 443); strings.Count(got, ",")+1 != api.MaxVPNPortRanges {
		t.Errorf("%d entries kept, want %d", strings.Count(got, ",")+1, api.MaxVPNPortRanges)
	}
}

// The list for a start: only the kinds chosen, the connection's server first,
// at most api.MaxVPNUDPServers addresses of UDP servers.
func TestVPNTargetListUDP(t *testing.T) {
	withEmptyVPNTargets(t)
	tlsT := api.DPIVPNTarget{IP: "203.0.113.7", Port: 443, SNI: "a.example"}
	wg := api.DPIVPNTarget{IP: "162.159.192.1", Port: 2408, Proto: api.VPNProtoWireGuard}
	noteVPNTargets(tlsT, wg)
	var quic []api.DPIVPNTarget
	for i := 0; i < api.MaxVPNUDPServers+4; i++ {
		q := api.DPIVPNTarget{IP: fmt.Sprintf("198.51.100.%d", i+1), Port: 443, Proto: api.VPNProtoQUIC}
		quic = append(quic, q)
		noteVPNTargets(q)
	}
	// Two targets on one address count once.
	noteVPNTargets(api.DPIVPNTarget{IP: quic[len(quic)-1].IP, Port: 8443, Proto: api.VPNProtoQUIC})

	if l := vpnTargetList(vpnKinds{TLS: "t"}); len(l) != 1 || l[0] != tlsT {
		t.Errorf("TLS only: %v", l)
	}
	vpnList.Lock()
	vpnList.conn = wg
	vpnList.Unlock()
	l := vpnTargetList(vpnKinds{TLS: "t", QUIC: "q", WireGuard: "w"})
	if l[0] != wg {
		t.Errorf("the connection's server is not first: %v", l[0])
	}
	udp := map[string]bool{}
	hasTLS := false
	for _, x := range l {
		if x.Proto != "" {
			udp[x.IP] = true
		} else {
			hasTLS = true
		}
	}
	if len(udp) != api.MaxVPNUDPServers || !hasTLS {
		t.Errorf("%d UDP addresses (want %d), TLS kept %v", len(udp), api.MaxVPNUDPServers, hasTLS)
	}
	if udp[quic[0].IP] || !udp[quic[len(quic)-1].IP] {
		t.Error("the UDP servers kept are not the most recently used")
	}
	k := vpnKinds{TLS: "t", QUIC: "q", WireGuard: "w"}
	if got := k.onlyWith([]api.DPIVPNTarget{tlsT, quic[0]}); got != (vpnKinds{TLS: "t", QUIC: "q"}) {
		t.Errorf("onlyWith: %+v", got)
	}
}

// A start with UDP kinds chosen: each kind's strategy checked against the
// sets by kind, and a kind goes in only with servers of its own.
func TestPlanVPNRequestKinds(t *testing.T) {
	withEmptyVPNTargets(t)
	withSettings(t, func(s *Settings) { s.VPN, s.VPNStrategy, s.VPNQUIC, s.VPNWireGuard = true, "", "gone", "wg-1" })
	m := api.DPIManifest{VPN: []api.DPIItem{
		{ID: "quic-1", Kind: api.VPNProtoQUIC}, {ID: "tls-1"}, {ID: "tls-2", Kind: api.VPNProtoTLS}, {ID: "quic-2", Kind: api.VPNProtoQUIC},
	}}
	noteVPNTargets(api.DPIVPNTarget{IP: "203.0.113.7", Port: 443},
		api.DPIVPNTarget{IP: "198.51.100.1", Port: 443, Proto: api.VPNProtoQUIC},
		api.DPIVPNTarget{IP: "162.159.192.1", Port: 2408, Proto: api.VPNProtoWireGuard})
	r, want, _ := planVPNRequest(m)
	if r == nil || r.Strategy != "tls-1" || r.QUIC != "quic-1" || r.WireGuard != "" || len(r.Targets) != 2 {
		t.Fatalf("request %+v: want tls-1 and quic-1 (the first QUIC one for a gone one), no WireGuard — the sets have none", r)
	}
	if want != (vpnKinds{TLS: "tls-1", QUIC: "quic-1"}) {
		t.Errorf("planned for %+v", want)
	}
	if got := reconcileVPNStrategy("quic-2", m); got != "tls-1" {
		t.Errorf("a QUIC strategy was taken for the TLS servers: %q", got)
	}
	// QUIC chosen with only QUIC servers known: the TLS strategy stays out.
	withEmptyVPNTargets(t)
	noteVPNTargets(api.DPIVPNTarget{IP: "198.51.100.1", Port: 443, Proto: api.VPNProtoQUIC})
	if r, _, _ := planVPNRequest(m); r == nil || r.Strategy != "" || r.QUIC != "quic-1" {
		t.Errorf("request %+v: want QUIC alone", r)
	}
	// Left off (the default), a kind's servers stay out of the list.
	withSettings(t, func(s *Settings) { s.VPNQUIC = "" })
	if r, _, _ := planVPNRequest(m); r != nil {
		t.Errorf("request %+v with QUIC off and only QUIC servers", r)
	}
}

// Whether a dial waits for the engine: a known UDP server left out of the
// engine is asked for by a connection, not by a test.
func TestVPNMissing(t *testing.T) {
	withEmptyVPNTargets(t)
	q := api.DPIVPNTarget{IP: "198.51.100.1", Port: 443, Proto: api.VPNProtoQUIC}
	tl := api.DPIVPNTarget{IP: "203.0.113.7", Port: 443}
	noteVPNTargets(q, tl)
	vpnList.Lock()
	defer vpnList.Unlock()
	vpnList.applied = vpnList.gen
	if vpnMissingLocked(q, false, false, false) {
		t.Error("waits for a kind the engine is not for")
	}
	if vpnMissingLocked(q, false, false, true) || vpnList.gen != vpnList.applied {
		t.Error("a test asks for a known UDP server")
	}
	if !vpnMissingLocked(tl, false, false, true) || vpnList.gen == vpnList.applied {
		t.Error("a test does not ask for a known TLS server left out")
	}
	vpnList.applied = vpnList.gen
	if !vpnMissingLocked(q, false, true, true) || vpnList.gen == vpnList.applied {
		t.Error("a connection does not ask for a known UDP server")
	}
	vpnList.sent = map[api.DPIVPNTarget]bool{q: true}
	if vpnMissingLocked(q, true, true, true) {
		t.Error("waits for a server the engine has")
	}
}

// What the app builds from links is what the helper takes: the hop ports, an
// IPv6 address, a WARP peer — CleanVPNTargets is the helper's own check.
func TestVPNTargetsPassTheHelper(t *testing.T) {
	var hops []string
	for i := 0; i < api.MaxVPNPortRanges+8; i++ {
		hops = append(hops, fmt.Sprintf("%d-%d", 20000+i*100, 20000+i*100+10))
	}
	var ts []api.DPIVPNTarget
	for _, raw := range []string{
		"vless://" + vlessUUID + "@203.0.113.7:443?security=reality&sni=www.example.com&pbk=AAAA&sid=ab&type=tcp#r",
		"hysteria2://pw@203.0.113.21:443?sni=h.example&mport=" + strings.Join(hops, ",") + "#hop",
		"hysteria://203.0.113.23:8443?auth=a&upmbps=10&downmbps=50&mport=9000:9100#h1",
		"tuic://" + vlessUUID + ":pw@[2001:db8::5]:443?sni=t.example&alpn=h3#tuic",
		"wireguard://cHJpdmF0ZWtleXByaXZhdGVrZXlwcml2YXRla2V5MDA%3D@162.159.192.1:2408?publickey=cHVibGlja2V5cHVibGlja2V5cHVibGlja2V5cHViMDA%3D&address=172.16.0.2%2F32&reserved=1,2,3#warp",
	} {
		n, err := link.ParseNode(raw)
		if err != nil {
			t.Fatalf("%s: %v", raw, err)
		}
		tg, ok := vpnTargetOf(n)
		if !ok {
			t.Fatalf("%s: not a target", n.Name)
		}
		ts = append(ts, tg)
	}
	got, err := zapret.CleanVPNTargets(ts)
	if err != nil {
		t.Fatalf("the helper refuses the app's targets: %v", err)
	}
	if len(got) != len(ts) {
		t.Errorf("%d targets kept of %d", len(got), len(ts))
	}
}

// The picker and its "use" work on one kind of server at a time.
func TestVPNPickKinds(t *testing.T) {
	for in, want := range map[string]string{"": "", "tls": "", "quic": api.VPNProtoQUIC, "wireguard": api.VPNProtoWireGuard} {
		if got, ok := vpnPickKind(in); !ok || got != want {
			t.Errorf("vpnPickKind(%q) = %q, %v; want %q", in, got, ok, want)
		}
	}
	if _, ok := vpnPickKind("shadowsocks"); ok {
		t.Error("an unknown kind was taken")
	}
	if vpnKindName("") != "tls" || vpnKindName(api.VPNProtoQUIC) != "quic" {
		t.Error("vpnKindName")
	}
	m := api.DPIManifest{VPN: []api.DPIItem{{ID: "auto"}, {ID: "quic-general", Kind: api.VPNProtoQUIC}, {ID: "wg-general", Kind: api.VPNProtoWireGuard}}}
	var s Settings
	if !chooseVPNStrategy(&s, m, "quic-general") || !s.VPN || s.VPNQUIC != "quic-general" || s.VPNStrategy != "" || s.VPNWireGuard != "" {
		t.Errorf("a QUIC strategy: %+v", s)
	}
	if !chooseVPNStrategy(&s, m, "wg-general") || s.VPNWireGuard != "wg-general" || s.VPNQUIC != "quic-general" {
		t.Errorf("a WireGuard strategy: %+v", s)
	}
	if !chooseVPNStrategy(&s, m, "auto") || s.VPNStrategy != "auto" {
		t.Errorf("a TLS strategy: %+v", s)
	}
	if chooseVPNStrategy(&s, m, "gone") {
		t.Error("a strategy the sets do not have was taken")
	}
}

// An xhttp configuration whose download half has a server of its own: that
// server's handshake is the bypass's work too, by its own transport and TLS, and
// it is looked up when it is a name.
func TestTheDownloadServerOfXHTTPIsATargetToo(t *testing.T) {
	node := func(host, security, download string) *link.Node {
		return mustNode(t, "vless://"+vlessUUID+"@"+host+":443?security="+security+"&sni=up.example.com&type=xhttp&encryption=none&extra="+
			url.QueryEscape(`{"downloadSettings":`+download+`}`)+"#x")
	}
	up := api.DPIVPNTarget{IP: "203.0.113.7", Port: 443, SNI: "up.example.com"}
	for _, c := range []struct {
		name string
		n    *link.Node
		want []api.DPIVPNTarget
	}{
		{"TLS", node("203.0.113.7", "tls", `{"address":"203.0.113.8","port":8443,"network":"xhttp","security":"tls","tlsSettings":{"serverName":"Down.example.com"}}`),
			[]api.DPIVPNTarget{up, {IP: "203.0.113.8", Port: 8443, SNI: "down.example.com"}}},
		{"REALITY", node("203.0.113.7", "tls", `{"address":"203.0.113.8","port":443,"network":"xhttp","security":"reality","realitySettings":{"serverName":"site.example"}}`),
			[]api.DPIVPNTarget{up, {IP: "203.0.113.8", Port: 443, SNI: "site.example"}}},
		{"HTTP/3", node("203.0.113.7", "tls", `{"address":"203.0.113.8","port":443,"network":"xhttp","security":"tls","tlsSettings":{"alpn":["h3"]}}`),
			[]api.DPIVPNTarget{up, {IP: "203.0.113.8", Port: 443, Proto: api.VPNProtoQUIC}}},
		{"no TLS below", node("203.0.113.7", "tls", `{"address":"203.0.113.8","port":80,"network":"xhttp","security":"none"}`), []api.DPIVPNTarget{up}},
		{"no TLS above", node("203.0.113.7", "none", `{"address":"203.0.113.8","port":443,"network":"xhttp","security":"tls"}`),
			[]api.DPIVPNTarget{{IP: "203.0.113.8", Port: 443}}},
		{"the same server", node("203.0.113.7", "tls", `{"address":"203.0.113.7","port":443,"network":"xhttp","security":"tls","tlsSettings":{"serverName":"up.example.com"}}`),
			[]api.DPIVPNTarget{up}},
	} {
		if got := vpnTargetsOf(c.n); !slices.Equal(got, c.want) {
			t.Errorf("%s: %+v, want %+v", c.name, got, c.want)
		}
		if vpnTargetNamed(c.n) {
			t.Errorf("%s: addresses would be looked up", c.name)
		}
	}
	const down = `{"address":"down.example.com","port":443,"network":"xhttp","security":"tls"}`
	if !vpnTargetNamed(node("203.0.113.7", "tls", down)) || !vpnTargetNamed(node("up.example.com", "none", down)) {
		t.Error("a download server's name is not looked up")
	}
	if vpnTargetNamed(node("up.example.com", "none", `{"address":"203.0.113.8","port":443,"network":"xhttp","security":"tls"}`)) {
		t.Error("a server the bypass does not act on is looked up")
	}

	// A connection: both are the engine's, and the panel speaks of the server.
	f := withHelper(t)
	withSettings(t, func(s *Settings) { s.SitesOff, s.VPN, s.VPNStrategy = true, true, "tls-1" })
	noteVPNTargets(api.DPIVPNTarget{IP: "203.0.113.99", Port: 443})
	if err := SetEnabled(true); err != nil {
		t.Fatal(err)
	}
	EnsureConnServer(node("203.0.113.7", "tls", `{"address":"203.0.113.8","port":443,"network":"xhttp","security":"tls"}`))
	if !f.has("203.0.113.7") || !f.has("203.0.113.8") {
		t.Errorf("the engine has %+v", f.targets)
	}
	if strategy, note := ServerBypass(); strategy != "tls-1" || vpnList.conn != up {
		t.Errorf("the panel: %q, %q, of %+v", strategy, note, vpnList.conn)
	}
}
