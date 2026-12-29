//go:build linux

package main

import (
	"strings"
	"testing"
)

// The block is written as a script and applied in one go, so the script is the
// thing worth checking: a rule in the wrong order, or a missing accept, is the
// difference between "protected" and "this machine has no network".
func TestKillSwitchScript(t *testing.T) {
	s := killSwitchScript("vair0", []string{"172.19.0.0/30", "fdfe:dcba:9876::/126"}, []string{"203.0.113.139", "2a01:4f8::1"}, true, "system.slice/vair-helper.service", 2)

	for _, want := range []string{
		"type filter hook output priority 0; policy drop;",
		`oifname "lo" accept`,
		`oifname "vair0" accept`,
		`socket cgroupv2 level 2 "system.slice/vair-helper.service" accept`,
		"ip daddr 203.0.113.139 accept",
		"ip6 daddr 2a01:4f8::1 accept",
		"ip daddr { 10.0.0.0/8,",
		"ip6 daddr { fc00::/7,",
		// what the engine's own nat rules redirect before the route is redone
		"ip daddr 127.0.0.0/8 accept",
		"ip6 daddr ::1 accept",
		"ip daddr 172.19.0.0/30 accept",
		"ip6 daddr fdfe:dcba:9876::/126 accept",
	} {
		if !strings.Contains(s, want) {
			t.Errorf("missing from the ruleset:\n  %s\n--- got ---\n%s", want, s)
		}
	}
	// The policy is what makes it a block; everything else is an exception to
	// it, so the drop must come before the accepts it applies to.
	if strings.Index(s, "policy drop") > strings.Index(s, "accept") {
		t.Error("the accepts come before the policy")
	}
}

// What the engine has marked for the tunnel passes the output hook, where it
// still names the old interface, and leaves by the tunnel or not at all. Without
// a tunnel the mark opens nothing.
func TestKillSwitchHoldsTheMarkToTheTunnel(t *testing.T) {
	s := killSwitchScript("vair0", nil, nil, true, "", 0)
	out, post, ok := strings.Cut(s, "chain postrouting {")
	if !ok || strings.Count(out, "meta mark & 0x2023 == 0x2023 accept") != 1 {
		t.Fatalf("a program's UDP does not reach the tunnel:\n%s", s)
	}
	if !strings.Contains(post, "oifname { \"lo\", \"vair0\" } accept\n    meta mark & 0x2023 == 0x2023 drop\n") {
		t.Errorf("marked packets may leave by any interface:\n%s", post)
	}
	// The engine's connection to the server is tied to the network card, mark or
	// no mark.
	_, post, _ = strings.Cut(killSwitchScript("vair0", nil, []string{"203.0.113.10"}, true, "", 0), "chain postrouting {")
	if !strings.Contains(post, "    ip daddr 203.0.113.10 accept\n    meta mark & 0x2023 == 0x2023 drop\n") {
		t.Errorf("the server is out of reach for marked packets:\n%s", post)
	}
	if s := killSwitchScript("", nil, nil, true, "", 0); strings.Contains(s, "mark") {
		t.Errorf("the mark is let through with no tunnel:\n%s", s)
	}
}

// The table that goes up before the engine: there is no interface yet, so the
// only one it names is loopback — and it still lets out everything else the
// full table does, under the same drop policy.
func TestKillSwitchBeforeTheEngine(t *testing.T) {
	s := killSwitchScript("", []string{"172.19.0.0/30"}, []string{"203.0.113.10"}, true, "system.slice/vair-helper.service", 2)
	for _, want := range []string{
		"type filter hook output priority 0; policy drop;",
		`oifname "lo" accept`,
		`socket cgroupv2 level 2 "system.slice/vair-helper.service" accept`,
		"ip daddr 203.0.113.10 accept",
		"ip daddr 172.19.0.0/30 accept",
		"ip daddr { 10.0.0.0/8,",
	} {
		if !strings.Contains(s, want) {
			t.Errorf("missing from the ruleset:\n  %s\n--- got ---\n%s", want, s)
		}
	}
	if n := strings.Count(s, "ifname"); n != 1 {
		t.Errorf("%d interfaces named before the engine has made one:\n%s", n, s)
	}
}

// What the machine passes on for containers and other devices has the same
// block: the tunnel both ways, the local network when it is allowed, and none
// of the engine's own exceptions.
func TestKillSwitchHoldsWhatIsForwarded(t *testing.T) {
	chain := func(s string) string {
		_, after, ok := strings.Cut(s, "chain forward {")
		if !ok {
			t.Fatalf("no forward chain:\n%s", s)
		}
		after, _, _ = strings.Cut(after, "chain postrouting {")
		return after
	}
	s := chain(killSwitchScript("vair0", []string{"172.19.0.0/30"}, []string{"203.0.113.139"}, true, "system.slice/vair-helper.service", 2))
	for _, want := range []string{
		"type filter hook forward priority 0; policy drop;",
		`oifname "vair0" accept`,
		`iifname "vair0" accept`,
		"ip daddr { 10.0.0.0/8,",
		"ip6 daddr { fc00::/7,",
	} {
		if !strings.Contains(s, want) {
			t.Errorf("missing from the forward chain:\n  %s\n--- got ---\n%s", want, s)
		}
	}
	for _, not := range []string{"203.0.113.139", "cgroupv2"} {
		if strings.Contains(s, not) {
			t.Errorf("the engine's own exception %q is in the forward chain:\n%s", not, s)
		}
	}
	if s := chain(killSwitchScript("", nil, nil, false, "", 0)); strings.Contains(s, "accept") {
		t.Errorf("with no tunnel and no local network something is let through:\n%s", s)
	}
}

// Plain DNS stays in, though the local network is let through: the router would
// hand the name to the provider. After the engine's own exceptions, or the
// queries it has taken into the tunnel would be dropped with the rest.
func TestKillSwitchHoldsDNSToTheRouter(t *testing.T) {
	s := killSwitchScript("vair0", []string{"172.19.0.0/30"}, []string{"203.0.113.139"}, true, "system.slice/vair-helper.service", 2)
	out, fwd, _ := strings.Cut(s, "chain forward {")
	for name, c := range map[string]struct {
		chain string
		after []string
	}{
		"output":  {out, []string{`oifname "vair0" accept`, "ip daddr 172.19.0.0/30 accept", "cgroupv2", "203.0.113.139"}},
		"forward": {fwd, []string{`oifname "vair0" accept`, `iifname "vair0" accept`}},
	} {
		dns, lan := strings.Index(c.chain, "th dport 53 drop"), strings.Index(c.chain, "192.168.0.0/16")
		if dns < 0 || lan < 0 || dns > lan {
			t.Errorf("%s: DNS is not dropped before the local network is let through:\n%s", name, c.chain)
		}
		for _, a := range c.after {
			if i := strings.Index(c.chain, a); i < 0 || i > dns {
				t.Errorf("%s: %q does not come before the DNS rule:\n%s", name, a, c.chain)
			}
		}
	}
}

// Without the LAN exception nothing private is reachable — that is the
// "Block LAN traffic" setting, and it must actually change the ruleset.
func TestKillSwitchWithoutLAN(t *testing.T) {
	s := killSwitchScript("vair0", nil, nil, false, "x/y", 2)
	if strings.Contains(s, "192.168.0.0/16") {
		t.Error("LAN is allowed in a ruleset built without it")
	}
}

// The cgroup match needs a recent nft; the fallback has to be a real block
// rather than an empty table, or a machine without it would be left open while
// the app said it was protected.
func TestKillSwitchFallbackIsStillABlock(t *testing.T) {
	s := killSwitchScript("vair0", nil, []string{"203.0.113.139"}, false, "", 0)
	if strings.Contains(s, "cgroupv2") {
		t.Error("the fallback still asks for the cgroup match")
	}
	if !strings.Contains(s, "policy drop") || !strings.Contains(s, "ip daddr 203.0.113.139 accept") {
		t.Errorf("the fallback is not a working block:\n%s", s)
	}
}

// An address that is not one never reaches the script: the handler rejects the
// request, and this is the second pair of eyes on the same question.
func TestKillSwitchIgnoresNonAddresses(t *testing.T) {
	s := killSwitchScript("vair0", []string{"not a prefix; nft flush ruleset"}, []string{"example.org; nft flush ruleset"}, false, "", 0)
	if strings.Contains(s, "example.org") || strings.Contains(s, "flush") || strings.Contains(s, "prefix") {
		t.Errorf("a non-address reached the ruleset:\n%s", s)
	}
}

// The guard drops what is addressed to the tunnel's own prefixes on any other
// interface, and lets the tunnel and loopback through.
func TestGuardScript(t *testing.T) {
	s := guardScript("vair0", []string{"172.19.0.0/30", "fdfe:dcba:9876::/126", "not a prefix"}, nil)
	for _, want := range []string{
		"type filter hook postrouting priority 0; policy accept;",
		`oifname "lo" accept`,
		`oifname "vair0" accept`,
		"ip daddr 172.19.0.0/30 drop",
		"ip6 daddr fdfe:dcba:9876::/126 drop",
	} {
		if !strings.Contains(s, want) {
			t.Errorf("missing from the guard:\n  %s\n--- got ---\n%s", want, s)
		}
	}
	if strings.Contains(s, "prefix") {
		t.Errorf("a non-prefix reached the guard:\n%s", s)
	}
	if strings.Index(s, `oifname "vair0" accept`) > strings.Index(s, "drop") {
		t.Error("the tunnel's own interface is not let through before the drops")
	}
}

// With IPv6 blocked the guard holds it as well, and only it. The order is the
// policy: DNS is refused after the tunnel, the local network and the VPN server,
// and before what the engine opens.
func TestGuardKeepsIPv6In(t *testing.T) {
	v6 := &ipv6Block{servers: []string{"192.0.2.5", "2001:db8::5", "example.org; nft flush ruleset"}, cgroup: "system.slice/vair-helper.service", cgroupLevel: 2}
	s := guardScript("vair0", []string{"172.19.0.0/30", "fdfe:dcba:9876::/126"}, v6)
	_, chains, _ := strings.Cut(s, "chain output {")
	out, fwd, ok := strings.Cut(chains, "chain forward {")
	if !ok {
		t.Fatalf("no chains for IPv6:\n%s", s)
	}
	for name, c := range map[string]struct {
		chain string
		rules []string
	}{
		"output": {out, []string{
			"hook output priority 0; policy accept;", "meta nfproto != ipv6 accept", `oifname "lo" accept`, `oifname "vair0" accept`,
			"ip6 daddr { ::1, fc00::/7, fe80::/10, ff00::/8 } accept", "ip6 daddr fdfe:dcba:9876::/126 accept", "ip6 daddr 2001:db8::5 accept",
			"th dport 53 reject with icmpv6 type admin-prohibited", `socket cgroupv2 level 2 "system.slice/vair-helper.service" accept`,
			"\n    reject with icmpv6 type admin-prohibited\n  }",
		}},
		"forward": {fwd, []string{
			"hook forward priority 0; policy accept;", "meta nfproto != ipv6 accept", `oifname "vair0" accept`, `iifname "vair0" accept`,
			"ip6 daddr { ::1, fc00::/7, fe80::/10, ff00::/8 } accept", "\n    reject with icmpv6 type admin-prohibited\n  }",
		}},
	} {
		at := 0
		for _, r := range c.rules {
			i := strings.Index(c.chain[at:], r)
			if i < 0 {
				t.Fatalf("%s: %q is missing or out of order:\n%s", name, r, c.chain)
			}
			at += i
		}
	}
	for _, not := range []string{"2001:db8::5", "cgroupv2"} {
		if strings.Contains(fwd, not) {
			t.Errorf("what is let out for the engine is let through for other devices: %s\n%s", not, fwd)
		}
	}
	if strings.Contains(s, "flush") || strings.Contains(s, "192.0.2.5") {
		t.Errorf("an address that is not an IPv6 one reached the guard:\n%s", s)
	}
}

// IPv6 sent around the tunnel takes its DNS along: a question asked of an IPv6
// server, the router's local address included, was answered by the provider with
// leak protection on.
func TestGuardHoldsDNSOverIPv6(t *testing.T) {
	v6 := &ipv6Block{cgroup: "system.slice/vair-helper.service", cgroupLevel: 2, dnsOnly: true}
	_, out, ok := strings.Cut(guardScript("vair0", []string{"172.19.0.0/30"}, v6), "chain output {")
	if !ok {
		t.Fatal("no chain for it")
	}
	at := 0
	for _, r := range []string{"meta nfproto != ipv6 accept", `oifname { "lo", "vair0" } accept`,
		`socket cgroupv2 level 2 "system.slice/vair-helper.service" accept`, "meta l4proto { tcp, udp } th dport 53 reject with icmpv6 type admin-prohibited\n  }"} {
		i := strings.Index(out[at:], r)
		if i < 0 {
			t.Fatalf("%q is missing or out of order:\n%s", r, out)
		}
		at += i
	}
	if strings.Contains(out, "fe80") {
		t.Errorf("a router may be asked:\n%s", out)
	}
}

// An engine line is an error only when a level word says so, not when a word
// ends in one: sing-box's DNS answers say NOERROR.
func TestEngineLevelReadsWords(t *testing.T) {
	for line, want := range map[string]string{
		"+0700 2026-09-29 DEBUG [1 46ms] dns: exchanged example.com NOERROR 196": "info",
		"+0700 2026-09-29 ERROR [1 2ms] connection: open: timeout":               "error",
		"FATAL[0000] start service: x":                                           "error",
		"+0700 2026-09-29 WARN inbound/tun: something":                           "warn",
	} {
		if got := engineLevel(line); got != want {
			t.Errorf("%q: %s, want %s", line, got, want)
		}
	}
}
