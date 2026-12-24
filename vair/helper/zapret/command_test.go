package zapret

import (
	"net/netip"
	"strings"
	"testing"
)

func TestExcludeFilterShape(t *testing.T) {
	fake := netip.MustParsePrefix("198.18.0.0/15")
	tun := []netip.Addr{netip.MustParseAddr("172.19.0.1")}
	servers := []netip.Addr{netip.MustParseAddr("1.2.3.4"), netip.MustParseAddr("2a00:1450::1")}
	f := ExcludeFilter(fake, tun, servers)

	for _, want := range []string{
		"ip.DstAddr>=198.18.0.0 and ip.DstAddr<=198.19.255.255",
		"ip.SrcAddr>=198.18.0.0 and ip.SrcAddr<=198.19.255.255",
		"ip.DstAddr=172.19.0.1",
		"ip.DstAddr=1.2.3.4",
		"ipv6.DstAddr=2a00:1450::1",
		"ipv6.SrcAddr=2a00:1450::1",
	} {
		if !strings.Contains(f, want) {
			t.Errorf("filter missing %q\n got: %s", want, f)
		}
	}
	// The ternary idiom, and no negation that WinDivert would refuse.
	if !strings.HasSuffix(f, "? false : true)") {
		t.Errorf("filter is not the (… ? false : true) idiom: %s", f)
	}
	if strings.ContainsAny(f, "!") || strings.Contains(f, "not ") {
		t.Errorf("filter uses negation WinDivert cannot compile: %s", f)
	}
}

func TestExcludeFilterEmpty(t *testing.T) {
	if f := ExcludeFilter(netip.Prefix{}, nil, nil); f != "" {
		t.Errorf("empty inputs gave %q, want \"\"", f)
	}
}

func TestExcludeFilterCap(t *testing.T) {
	var servers []netip.Addr
	for i := 0; i < 100; i++ {
		servers = append(servers, netip.AddrFrom4([4]byte{10, 0, byte(i >> 8), byte(i)}))
	}
	f := ExcludeFilter(netip.Prefix{}, nil, servers)
	// Two tests per address, capped at ExcludeLimit.
	got := strings.Count(f, "ip.DstAddr=")
	if got != ExcludeLimit {
		t.Errorf("capped filter has %d dst tests, want %d", got, ExcludeLimit)
	}
}

func TestExcludeFilterTunFirst(t *testing.T) {
	// The TUN address must survive the cap even when servers would fill it.
	var servers []netip.Addr
	for i := 0; i < ExcludeLimit+10; i++ {
		servers = append(servers, netip.AddrFrom4([4]byte{10, 0, byte(i >> 8), byte(i)}))
	}
	tun := []netip.Addr{netip.MustParseAddr("172.19.0.1")}
	f := ExcludeFilter(netip.Prefix{}, tun, servers)
	if !strings.Contains(f, "ip.DstAddr=172.19.0.1") {
		t.Error("TUN address was dropped by the cap; it must come first")
	}
}

// With UDP VPN servers, the exclusion still comes first, and of a UDP
// server's packets only an outgoing handshake is let through; the raw part
// captures those handshakes whatever their port. (The semantics were checked
// against WinDivert's own WinDivertHelperEvalFilter; here the shape.)
func TestCaptureFilterUDP(t *testing.T) {
	fake := netip.MustParsePrefix("198.18.0.0/15")
	tun := []netip.Addr{netip.MustParseAddr("172.19.0.1")}
	udp := []netip.Addr{netip.MustParseAddr("203.0.113.9"), netip.MustParseAddr("2001:db8::5")}
	servers := []netip.Addr{netip.MustParseAddr("1.2.3.4")}
	f, part, err := CaptureFilter(fake, tun, udp, servers)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(f, "((ip.DstAddr>=198.18.0.0") || !strings.Contains(f, "ip.DstAddr=1.2.3.4 or ip.SrcAddr=1.2.3.4 ? false : ((udp and (ip.DstAddr=203.0.113.9 or ip.SrcAddr=203.0.113.9 or ipv6.DstAddr=2001:db8::5 or ipv6.SrcAddr=2001:db8::5)) ? (outbound and ("+handshakeShape+")) : true))") {
		t.Errorf("filter %s", f)
	}
	if part != "outbound and udp and (ip.DstAddr=203.0.113.9 or ipv6.DstAddr=2001:db8::5) and ("+handshakeShape+")" {
		t.Errorf("handshakes %s", part)
	}
	if strings.ContainsAny(f+part, "!") || strings.Contains(f+part, "not ") {
		t.Errorf("negation WinDivert cannot compile: %s / %s", f, part)
	}
	// The kill-switch's blocks read the raw parts' ports; this one names none
	// (the profiles' ports say where the engine sends it, see captureOf).
	if tcpP, udpP := RawPartPorts(part); len(tcpP)+len(udpP) != 0 {
		t.Errorf("the handshakes' capture names ports: %v %v", tcpP, udpP)
	}

	// Nothing else to exclude: the UDP clause alone.
	f, _, err = CaptureFilter(netip.Prefix{}, nil, udp[:1], nil)
	if err != nil || f != "((udp and (ip.DstAddr=203.0.113.9 or ip.SrcAddr=203.0.113.9)) ? (outbound and ("+handshakeShape+")) : true)" {
		t.Errorf("filter %q, %v", f, err)
	}
	// No UDP servers: ExcludeFilter's filter, no raw part.
	f, part, err = CaptureFilter(fake, tun, nil, servers)
	if err != nil || f != ExcludeFilter(fake, tun, servers) || part != "" {
		t.Errorf("without UDP servers: %q %q %v", f, part, err)
	}
}

// Every UDP server must be in the filter — one left out would have its tunnel
// captured by port — while the servers to exclude fill what is left.
func TestCaptureFilterBudget(t *testing.T) {
	addrs := func(n int, b byte) []netip.Addr {
		var out []netip.Addr
		for i := 0; i < n; i++ {
			out = append(out, netip.AddrFrom4([4]byte{203, b, byte(i >> 8), byte(i)}))
		}
		return out
	}
	tun := addrs(4, 1)
	if _, _, err := CaptureFilter(netip.Prefix{}, tun, addrs(16, 2), addrs(50, 3)); err != nil {
		t.Errorf("the most UDP servers a request may carry do not fit: %v", err)
	}
	f, _, _ := CaptureFilter(netip.Prefix{}, tun, addrs(16, 2), addrs(50, 3))
	if got := strings.Count(f, "203.3."); got != 2*(ExcludeLimit-4-16*udpServerCost) {
		t.Errorf("%d excluded-server tests, want what is left of the limit", got)
	}
	if _, _, err := CaptureFilter(netip.Prefix{}, tun, addrs(19, 2), nil); err == nil {
		t.Error("UDP servers past the filter's room were accepted")
	}
}

func TestBuildWinwsArgsDefaults(t *testing.T) {
	preset, err := ParsePreset([]byte("--new\n--filter-tcp=443\n--lua-desync=multisplit:pos=1\n"))
	if err != nil {
		t.Fatal(err)
	}
	args, err := BuildWinwsArgs(Command{Plan: one(preset), Exclude: "(ip.DstAddr=1.2.3.4 ? false : true)"})
	if err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(args, " ")
	for _, want := range []string{
		"--lua-init=@lua/zapret-lib.lua",
		"--lua-init=@lua/zapret-antidpi.lua",
		"--wf-tcp-out=80,443",
		"--wf-udp-out=443",
		"--wf-raw-filter=(ip.DstAddr=1.2.3.4 ? false : true)",
		"--filter-tcp=443",
	} {
		if !strings.Contains(joined, want) {
			t.Errorf("args missing %q\n got: %s", want, joined)
		}
	}
	// The Lua globals must come before the first profile.
	if iLua, iNew := strings.Index(joined, "--lua-init"), strings.Index(joined, "--new"); iLua > iNew {
		t.Error("Lua globals must precede the first --new")
	}
}

func TestBuildWinwsArgsDropsOwnedGlobals(t *testing.T) {
	// A preset that sets service-owned globals: they must be dropped, not
	// duplicated, and the service's values used.
	preset, err := ParsePreset([]byte("--wf-tcp-out=8080\n--lua-init=@lua/zapret-lib.lua\n--new\n--lua-desync=multisplit:pos=1\n"))
	if err != nil {
		t.Fatal(err)
	}
	args, err := BuildWinwsArgs(Command{Plan: one(preset)})
	if err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(args, " ")
	if strings.Contains(joined, "8080") {
		t.Errorf("preset's own capture port survived: %s", joined)
	}
	if n := strings.Count(joined, "--lua-init=@lua/zapret-lib.lua"); n != 1 {
		t.Errorf("zapret-lib.lua appears %d times, want 1: %s", n, joined)
	}
	if !strings.Contains(joined, "--wf-tcp-out=80,443") {
		t.Errorf("service capture ports missing: %s", joined)
	}
}

func TestBuildWinwsArgsMergesPresetFilter(t *testing.T) {
	preset, err := ParsePreset([]byte("--wf-raw-filter=udp.DstPort==443\n--new\n--lua-desync=multisplit:pos=1\n"))
	if err != nil {
		t.Fatal(err)
	}
	args, err := BuildWinwsArgs(Command{Plan: one(preset), Exclude: "(ip.DstAddr=1.2.3.4 ? false : true)"})
	if err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(args, " ")
	want := "--wf-raw-filter=(udp.DstPort==443) and (ip.DstAddr=1.2.3.4 ? false : true)"
	if !strings.Contains(joined, want) {
		t.Errorf("preset filter not merged with the exclusion\n want %q\n got %s", want, joined)
	}
	// Only one --wf-raw-filter in the end.
	if n := strings.Count(joined, "--wf-raw-filter="); n != 1 {
		t.Errorf("%d raw filters, want 1: %s", n, joined)
	}
}

func TestBuildWinwsArgsNoProfile(t *testing.T) {
	// A "preset" with options but no --new is malformed.
	preset, err := ParsePreset([]byte("--filter-tcp=443\n--lua-desync=multisplit:pos=1\n"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := BuildWinwsArgs(Command{Plan: one(preset)}); err == nil {
		t.Fatal("accepted a preset with no profile")
	}
}

func TestBuildNfqwsArgsDefaults(t *testing.T) {
	preset, err := ParsePreset([]byte("--new\n--filter-tcp=443\n--lua-desync=multisplit:pos=1\n"))
	if err != nil {
		t.Fatal(err)
	}
	args, err := BuildNfqwsArgs(NfqwsCommand{Plan: one(preset), QueueNum: 200})
	if err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(args, " ")
	for _, want := range []string{
		"--lua-init=@lua/zapret-lib.lua",
		"--lua-init=@lua/zapret-antidpi.lua",
		"--qnum=200",
		"--filter-tcp=443",
		"--new",
	} {
		if !strings.Contains(joined, want) {
			t.Errorf("args missing %q\n got: %s", want, joined)
		}
	}
	// nfqws2 takes no WinDivert (--wf-*) options — the capture is nftables.
	if strings.Contains(joined, "--wf-") {
		t.Errorf("nfqws2 args carry a WinDivert option: %s", joined)
	}
	// The Lua globals must come before the first profile.
	if iLua, iNew := strings.Index(joined, "--lua-init"), strings.Index(joined, "--new"); iLua > iNew {
		t.Error("Lua globals must precede the first --new")
	}
}

func TestBuildNfqwsArgsDropsWinDivert(t *testing.T) {
	// A shared preset may carry a --wf-* (winws2) option and its own --lua-init;
	// nfqws2 gets the service's Lua and queue, and no --wf-*.
	preset, err := ParsePreset([]byte("--wf-raw-filter=udp.DstPort==443\n--lua-init=@lua/zapret-lib.lua\n--new\n--lua-desync=multisplit:pos=1\n"))
	if err != nil {
		t.Fatal(err)
	}
	args, err := BuildNfqwsArgs(NfqwsCommand{Plan: one(preset), QueueNum: 42})
	if err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(args, " ")
	if strings.Contains(joined, "--wf-") {
		t.Errorf("a WinDivert option survived: %s", joined)
	}
	if n := strings.Count(joined, "--lua-init=@lua/zapret-lib.lua"); n != 1 {
		t.Errorf("zapret-lib.lua appears %d times, want 1: %s", n, joined)
	}
	if !strings.Contains(joined, "--qnum=42") {
		t.Errorf("queue number missing: %s", joined)
	}
}

func TestBuildNfqwsArgsNoProfile(t *testing.T) {
	preset, err := ParsePreset([]byte("--filter-tcp=443\n--lua-desync=multisplit:pos=1\n"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := BuildNfqwsArgs(NfqwsCommand{Plan: one(preset), QueueNum: 1}); err == nil {
		t.Fatal("accepted a preset with no profile")
	}
}

func TestBuildWinwsArgsHostlistsPerProfile(t *testing.T) {
	// Two profiles: both must carry both hostlists, because zapret starts each
	// profile fresh at --new and does not carry a hostlist across.
	preset, err := ParsePreset([]byte(
		"--filter-tcp=443 --lua-desync=multisplit:pos=1 --new --filter-tcp=80 --lua-desync=multisplit:pos=2 --new"))
	if err != nil {
		t.Fatal(err)
	}
	args, err := BuildWinwsArgs(Command{Plan: one(preset, "lists/ru.txt", "/run/x/user.txt")})
	if err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(args, " ")
	if n := strings.Count(joined, "--hostlist=lists/ru.txt"); n != 2 {
		t.Errorf("service hostlist appears %d times, want one per profile (2): %s", n, joined)
	}
	if n := strings.Count(joined, "--hostlist=/run/x/user.txt"); n != 2 {
		t.Errorf("user hostlist appears %d times, want 2: %s", n, joined)
	}
	// The first profile's hostlist sits inside it, before the first --new.
	if strings.Index(joined, "--hostlist=lists/ru.txt") > strings.Index(joined, "--new") {
		t.Errorf("the first profile's hostlist landed after its --new: %s", joined)
	}
}

func TestBuildWinwsArgsDropsPresetHostlist(t *testing.T) {
	// WHICH sites is the user's selection, not the preset's: a preset's own
	// --hostlist / --hostlist-domains is dropped, the service's used instead.
	preset, err := ParsePreset([]byte(
		"--filter-tcp=443 --hostlist=lists/preset.txt --hostlist-domains=foo.example --lua-desync=multisplit:pos=1 --new"))
	if err != nil {
		t.Fatal(err)
	}
	args, err := BuildWinwsArgs(Command{Plan: one(preset, "lists/ru.txt")})
	if err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(args, " ")
	if strings.Contains(joined, "preset.txt") || strings.Contains(joined, "foo.example") {
		t.Errorf("the preset's own hostlist survived: %s", joined)
	}
	if !strings.Contains(joined, "--hostlist=lists/ru.txt") {
		t.Errorf("the service hostlist is missing: %s", joined)
	}
}

func TestBuildNfqwsArgsHostlistsPerProfile(t *testing.T) {
	preset, err := ParsePreset([]byte(
		"--filter-tcp=443 --hostlist=lists/preset.txt --lua-desync=multisplit:pos=1 --new --filter-tcp=80 --lua-desync=multisplit:pos=2 --new"))
	if err != nil {
		t.Fatal(err)
	}
	args, err := BuildNfqwsArgs(NfqwsCommand{Plan: one(preset, "lists/ru.txt", "/run/x/user.txt"), QueueNum: 200})
	if err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(args, " ")
	if strings.Contains(joined, "preset.txt") {
		t.Errorf("the preset's own hostlist survived on nfqws2: %s", joined)
	}
	if n := strings.Count(joined, "--hostlist=lists/ru.txt"); n != 2 {
		t.Errorf("service hostlist appears %d times, want 2: %s", n, joined)
	}
	if n := strings.Count(joined, "--hostlist=/run/x/user.txt"); n != 2 {
		t.Errorf("user hostlist appears %d times, want 2: %s", n, joined)
	}
}

// one is a plan of a single group: the preset's profiles with the given
// hostlists (none for a game-like group).
func one(preset []string, hostlists ...string) Plan {
	return Plan{Groups: []Group{{Args: preset, Hostlists: hostlists}}}
}
