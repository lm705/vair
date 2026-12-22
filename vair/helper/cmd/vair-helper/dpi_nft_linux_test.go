//go:build linux

package main

import (
	"strings"
	"testing"

	"vair/helper/zapret"
)

func TestDPINftScript(t *testing.T) {
	s := dpiNftScript(200, dpiFwmark, []string{"198.18.0.0/15", "1.2.3.4"}, []string{"2a00::1"}, nil, nil, dpiHandshakes{})
	for _, want := range []string{
		"table inet vair_dpi {",
		"type filter hook output priority mangle; policy accept;",
		"meta mark and 0x40000000 == 0x40000000 accept",
		"oifname \"lo\" accept",
		"oifname \"vair*\" accept",
		"iifname \"vair*\" accept",
		"ip daddr { 198.18.0.0/15, 1.2.3.4 } accept",
		"ip6 daddr { 2a00::1 } accept",
		"tcp dport { 80, 443 } ct original packets 1-20 queue num 200 bypass",
		"udp dport 443 ct original packets 1-20 queue num 200 bypass",
		// The incoming chain: only what opens, refuses or closes a connection.
		"type filter hook input priority mangle; policy accept;",
		"ip saddr { 198.18.0.0/15, 1.2.3.4 } accept",
		"tcp sport { 80, 443 } tcp flags & (syn | ack) == syn | ack queue num 200 bypass",
		"tcp sport { 80, 443 } tcp flags & (fin | rst) != 0 queue num 200 bypass",
	} {
		if !strings.Contains(s, want) {
			t.Errorf("missing %q\n got:\n%s", want, s)
		}
	}
	// The mark/loopback accepts must precede the queue rules, or nfqws2's own
	// re-injected packets would be queued in an endless loop.
	if strings.Index(s, "queue num") < strings.Index(s, "meta mark") {
		t.Error("a queue rule precedes the mark-exclusion")
	}
	// And the tunnel's own packets, both ways, before anything is queued: the
	// engine's stack behind the TUN takes a fake for data.
	if strings.Index(s, "queue num") < strings.Index(s, "oifname \"vair*\"") {
		t.Error("a queue rule precedes the TUN exclusion")
	}
	in := s[strings.Index(s, "chain input"):]
	if strings.Index(in, "queue num") < strings.Index(in, "iifname \"vair*\"") {
		t.Error("an incoming queue rule precedes the TUN exclusion")
	}
}

func TestDPINftScriptPortsAndEmpty(t *testing.T) {
	s := dpiNftScript(5, dpiFwmark, nil, nil, zapret.Ports(443), zapret.Ports(443, 500), dpiHandshakes{})
	if !strings.Contains(s, "tcp dport 443 ct original packets 1-20 queue num 5 bypass") {
		t.Errorf("custom tcp port wrong: %s", s)
	}
	if !strings.Contains(s, "udp dport { 443, 500 } ct original packets 1-20 queue num 5 bypass") {
		t.Errorf("custom udp ports wrong: %s", s)
	}
	// A voice section's port ranges reach the queue rule as ranges.
	voice := zapret.MergePorts(zapret.Ports(443), zapret.ParsePorts("19294-19344,50000-50100"))
	if s := dpiNftScript(5, dpiFwmark, nil, nil, nil, voice, dpiHandshakes{}); !strings.Contains(s, "udp dport { 443, 19294-19344, 50000-50100 } ct original packets 1-20 queue num 5 bypass") {
		t.Errorf("udp port ranges wrong: %s", s)
	}
	// No exclude lines when there is nothing to exclude.
	if strings.Contains(s, "daddr {") || strings.Contains(s, "saddr {") {
		t.Errorf("an exclude set appeared with no excludes: %s", s)
	}
}

// The UDP VPN servers: of what goes to them, only a packet of their
// handshake's shape is queued — with no packet limit, since WireGuard renews
// its keys on the same flow — and the rest is accepted before the capture by
// port can queue the tunnel's packets.
func TestDPINftScriptHandshakes(t *testing.T) {
	hs := dpiHandshakes{
		V4:    []string{"203.0.113.9", "162.159.192.1", "10.0.0.0/8", "2001:db8::5"},
		V6:    []string{"2001:db8::5", "203.0.113.9"},
		Ports: zapret.MergePorts(zapret.Ports(2408, 8443), zapret.ParsePorts("20000-30000")),
	}
	s := dpiNftScript(200, dpiFwmark, []string{"198.18.0.0/15"}, nil, nil, zapret.ParsePorts("443,1024-65535"), hs)
	for _, want := range []string{
		"ip daddr { 203.0.113.9, 162.159.192.1 } udp dport { 2408, 8443, 20000-30000 } udp length 156 @th,64,8 0x01 queue num 200 bypass",
		"ip daddr { 203.0.113.9, 162.159.192.1 } udp dport { 2408, 8443, 20000-30000 } udp length >= 1208 @th,64,8 & 0xc0 == 0xc0 queue num 200 bypass",
		"ip daddr { 203.0.113.9, 162.159.192.1 } meta l4proto udp accept",
		"ip6 daddr { 2001:db8::5 } udp dport { 2408, 8443, 20000-30000 } udp length 156 @th,64,8 0x01 queue num 200 bypass",
		"ip6 daddr { 2001:db8::5 } meta l4proto udp accept",
	} {
		if !strings.Contains(s, want) {
			t.Errorf("missing %q\n got:\n%s", want, s)
		}
	}
	accept := strings.Index(s, "meta l4proto udp accept")
	if byPort := strings.Index(s, "udp dport { 443, 1024-65535 } ct original packets"); byPort < 0 || accept > byPort {
		t.Errorf("the capture by port comes before the UDP servers' accept:\n%s", s)
	}
	if strings.Index(s, "udp length 156") < strings.Index(s, "daddr { 198.18.0.0/15 } accept") {
		t.Error("a handshake rule precedes the exclusions")
	}
	if strings.Contains(s, "10.0.0.0/8") {
		t.Error("a prefix got into the UDP servers' rules")
	}
	// None: no rules.
	if s := dpiNftScript(200, dpiFwmark, nil, nil, nil, nil, dpiHandshakes{}); strings.Contains(s, "udp length") || strings.Contains(s, "l4proto") {
		t.Errorf("handshake rules without UDP servers:\n%s", s)
	}
}

func TestDPIEngineLinuxStatusIdle(t *testing.T) {
	d := &dpiEngineLinux{path: "/does/not/exist/nfqws2"}
	d.configureExcludes([]string{"198.18.0.0/15"}, nil)
	if st := d.Status(); st.Running {
		t.Error("a fresh engine reports running")
	}
}
