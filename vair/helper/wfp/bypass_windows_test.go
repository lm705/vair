package wfp

import (
	"testing"
	"unsafe"
)

// The DPI bypass's packets come back as System's (see SetBypass): a block lets
// System out on the bypass's ports, on the outgoing layers, and nowhere else.
func TestTheDPIBypassIsLetOutAsSystemOnItsPortsOnly(t *testing.T) {
	b := Bypass{
		TCP: []PortRange{{80, 80}, {443, 443}, {2053, 2053}},
		UDP: []PortRange{{443, 443}, {50000, 50100}},
	}
	specs := blockPolicy(BlockOptions{
		Tunnel: 9,
		Apps:   []string{`C:\vair\bin\xray.exe`, `C:\vair\bin\sing-box.exe`, `C:\vair\Vair.exe`},
		LAN:    true,
		Bypass: b,
	})
	if len(specs) > MaxFilters {
		t.Fatalf("%d filters with every exception, more than the %d reserved keys", len(specs), MaxFilters)
	}
	for _, layer := range []string{"v4", "v6"} {
		f := policyFilters(specs, layer)
		suffix := " (IPv4)"
		if layer == "v6" {
			suffix = " (IPv6)"
		}
		for _, c := range []struct {
			proto uint8
			name  string
			ports []PortRange
		}{{6, "TCP", b.TCP}, {17, "UDP", b.UDP}} {
			s, ok := f["Vair: the DPI bypass's re-sent packets, "+c.name+suffix]
			if !ok {
				t.Fatalf("%s: no filter for the bypass's %s packets", layer, c.name)
			}
			if s.action != fwpActionPermit || s.weight != wfpWeightApps {
				t.Errorf("%s %s: action %#x weight %d", layer, c.name, s.action, s.weight)
			}
			if len(s.conds) != 2+len(c.ports) {
				t.Fatalf("%s %s: %d conditions", layer, c.name, len(s.conds))
			}
			if s.conds[0].field != fwpmConditionALEAppID || s.conds[0].app != systemApp {
				t.Errorf("%s %s: not limited to System: %+v", layer, c.name, s.conds[0])
			}
			if s.conds[1].field != fwpmConditionIPProtocol || s.conds[1].u8 != c.proto {
				t.Errorf("%s %s: protocol %+v", layer, c.name, s.conds[1])
			}
			for i, r := range c.ports {
				got := s.conds[2+i]
				if got.field != fwpmConditionIPRemotePort {
					t.Errorf("%s %s: condition %d is not a remote port", layer, c.name, i)
				}
				if r.Lo == r.Hi && (got.match != fwpMatchEqual || got.u16 != r.Lo) {
					t.Errorf("%s %s: port %d as %+v", layer, c.name, r.Lo, got)
				}
				if r.Lo != r.Hi && (got.match != fwpMatchRange || got.kind != fwpRangeType || got.lo != r.Lo || got.hi != r.Hi) {
					t.Errorf("%s %s: range %v as %+v", layer, c.name, r, got)
				}
			}
		}
	}
	for _, s := range specs {
		inbound := s.layer == fwpmLayerALEAuthRecvAcceptV4 || s.layer == fwpmLayerALEAuthRecvAcceptV6
		if inbound && len(s.conds) > 0 && s.conds[0].app == systemApp {
			t.Errorf("System let in from outside: %q", s.name)
		}
	}
	// No bypass, no door.
	for _, s := range blockPolicy(BlockOptions{Apps: []string{`C:\vair\Vair.exe`}}) {
		for _, c := range s.conds {
			if c.app == systemApp {
				t.Errorf("System let out with no bypass running: %q", s.name)
			}
		}
	}
}

// The System process's identifier is its name in UTF-16 with the zero — the
// bytes Windows Firewall's own filters for "System" carry.
func TestSystemAppIDIsWhatWindowsFirewallUses(t *testing.T) {
	b := systemAppID()
	got := unsafe.Slice(b.data, b.size)
	want := []byte{0x53, 0, 0x79, 0, 0x73, 0, 0x74, 0, 0x65, 0, 0x6d, 0, 0, 0}
	if string(got) != string(want) {
		t.Errorf("System app id = % x, want % x", got, want)
	}
}

// A bypass that has not changed re-applies nothing, and SetBypass with no
// block standing touches no filtering engine — the engine starts and stops
// often, and most of the time there is no block at all.
func TestSetBypassWithNoBlockIsBookkeeping(t *testing.T) {
	bypass.Lock()
	saved, sessions, persistent := bypass.cur, len(bypass.sessions), bypass.persistent
	bypass.Unlock()
	if sessions != 0 || persistent != nil {
		t.Skip("a block of this process is standing")
	}
	t.Cleanup(func() { bypass.Lock(); bypass.cur = saved; bypass.Unlock() })
	b := Bypass{TCP: []PortRange{{443, 443}}}
	if err := SetBypass(b); err != nil {
		t.Fatal(err)
	}
	if err := SetBypass(b); err != nil {
		t.Fatal(err)
	}
	bypass.Lock()
	cur := bypass.cur
	bypass.Unlock()
	if !cur.equal(b) {
		t.Errorf("current bypass = %+v", cur)
	}
	if err := SetBypass(Bypass{}); err != nil {
		t.Fatal(err)
	}
}
