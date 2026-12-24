package wfp

import (
	"net/netip"
	"runtime"
	"testing"
	"unsafe"

	"golang.org/x/sys/windows"
)

// The structures handed to fwpuclnt.dll must match fwpmtypes.h byte for byte.
// These are the sizes and offsets of the 64-bit Windows headers; a field one
// slot out of place is not a crash but a filter that tests something else.
func TestWFPStructuresMatchTheHeaders(t *testing.T) {
	if runtime.GOARCH != "amd64" && runtime.GOARCH != "arm64" {
		t.Skip("layouts below are the 64-bit ones")
	}
	var f fwpmFilter0
	sizes := []struct {
		name      string
		got, want uintptr
	}{
		{"FWPM_DISPLAY_DATA0", unsafe.Sizeof(fwpmDisplayData0{}), 16},
		{"FWP_BYTE_BLOB", unsafe.Sizeof(fwpByteBlob{}), 16},
		{"FWPM_SESSION0", unsafe.Sizeof(fwpmSession0{}), 72},
		{"FWPM_PROVIDER0", unsafe.Sizeof(fwpmProvider0{}), 64},
		{"FWPM_SUBLAYER0", unsafe.Sizeof(fwpmSublayer0{}), 72},
		{"FWP_VALUE0", unsafe.Sizeof(fwpValue0{}), 16},
		{"FWP_CONDITION_VALUE0", unsafe.Sizeof(fwpConditionValue0{}), 16},
		{"FWPM_FILTER_CONDITION0", unsafe.Sizeof(fwpmFilterCondition0{}), 40},
		{"FWPM_ACTION0", unsafe.Sizeof(fwpmAction0{}), 20},
		{"FWPM_FILTER0", unsafe.Sizeof(f), 200},
		{"FWPM_CALLOUT0", unsafe.Sizeof(fwpmCallout0{}), 88},
		{"FWP_V4_ADDR_AND_MASK", unsafe.Sizeof(fwpV4AddrAndMask{}), 8},
		{"FWP_V6_ADDR_AND_MASK", unsafe.Sizeof(fwpV6AddrAndMask{}), 17},
		{"FWP_RANGE0", unsafe.Sizeof(fwpRange0{}), 32},
		{"filter.providerKey", unsafe.Offsetof(f.providerKey), 40},
		{"filter.layerKey", unsafe.Offsetof(f.layerKey), 64},
		{"filter.subLayerKey", unsafe.Offsetof(f.subLayerKey), 80},
		{"filter.weight", unsafe.Offsetof(f.weight), 96},
		{"filter.numFilterConditions", unsafe.Offsetof(f.numFilterConditions), 112},
		{"filter.filterCondition", unsafe.Offsetof(f.filterCondition), 120},
		{"filter.action", unsafe.Offsetof(f.action), 128},
		{"filter.providerContextKey", unsafe.Offsetof(f.providerContextKey), 152},
		{"filter.reserved", unsafe.Offsetof(f.reserved), 168},
		{"filter.filterId", unsafe.Offsetof(f.filterID), 176},
		{"filter.effectiveWeight", unsafe.Offsetof(f.effectiveWeight), 184},
		{"sublayer.providerKey", unsafe.Offsetof(fwpmSublayer0{}.providerKey), 40},
		{"sublayer.weight", unsafe.Offsetof(fwpmSublayer0{}.weight), 64},
		{"session.sid", unsafe.Offsetof(fwpmSession0{}.sid), 48},
		{"condition.conditionValue", unsafe.Offsetof(fwpmFilterCondition0{}.conditionValue), 24},
	}
	for _, s := range sizes {
		if s.got != s.want {
			t.Errorf("%s = %d, want %d", s.name, s.got, s.want)
		}
	}
}

func policyFilters(specs []wfpFilterSpec, layer string) map[string]wfpFilterSpec {
	out := map[string]wfpFilterSpec{}
	for _, s := range specs {
		if (layer == "v4" && s.layer == fwpmLayerALEAuthConnectV4) || (layer == "v6" && s.layer == fwpmLayerALEAuthConnectV6) {
			out[s.name] = s
		}
	}
	return out
}

// What the block lets out, and in what order. The order is the policy: WFP
// decides by the highest-weight filter that matches.
func TestBlockPolicyOrdersItsExceptions(t *testing.T) {
	specs := blockPolicy(BlockOptions{
		Tunnel: 0x1234,
		Apps:   []string{`C:\vair\bin\xray.exe`, `C:\vair\bin\sing-box.exe`, `C:\vair\Vair.exe`},
		LAN:    true,
	})
	keys := map[string]bool{}
	for _, s := range specs {
		k := s.key.String()
		if keys[k] {
			t.Fatalf("key %s used twice", k)
		}
		keys[k] = true
	}
	if specs[0].key != FilterKey(0) || specs[1].key != FilterKey(1) ||
		specs[0].action != fwpActionBlock || len(specs[0].conds) != 0 || specs[0].weight != wfpWeightBlockAll {
		t.Fatalf("the block-all pair must sit at keys 0 and 1 with no conditions and the lowest weight")
	}
	for _, layer := range []string{"v4", "v6"} {
		f := policyFilters(specs, layer)
		name := func(s string) string {
			if layer == "v4" {
				return "Vair: " + s + " (IPv4)"
			}
			return "Vair: " + s + " (IPv6)"
		}
		must := func(n string, action uint32, weight uint8) wfpFilterSpec {
			t.Helper()
			s, ok := f[name(n)]
			if !ok {
				t.Fatalf("%s: no filter %q", layer, name(n))
			}
			if s.action != action || s.weight != weight {
				t.Errorf("%s %q: action %#x weight %d, want %#x %d", layer, n, s.action, s.weight, action, weight)
			}
			return s
		}
		must("loopback", fwpActionPermit, wfpWeightLoopback)
		for _, app := range []string{"xray.exe", "sing-box.exe", "Vair.exe"} {
			must("program "+app, fwpActionPermit, wfpWeightApps)
		}
		tun := must("the tunnel", fwpActionPermit, wfpWeightTunnel)
		if tun.conds[0].u64 != 0x1234 || tun.conds[0].field != fwpmConditionIPLocalInterface {
			t.Errorf("%s: the tunnel permit does not name the tunnel's interface", layer)
		}
		dns := must("no DNS outside the tunnel", fwpActionBlock, wfpWeightNoDNS)
		if dns.conds[0].field != fwpmConditionIPRemotePort || dns.conds[0].u16 != 53 {
			t.Errorf("%s: the DNS block is not on remote port 53", layer)
		}
		lan := must("local network", fwpActionPermit, wfpWeightLAN)
		for _, c := range lan.conds {
			if c.prefix.Addr().Is6() != (layer == "v6") {
				t.Errorf("%s: LAN filter carries %v from the other family", layer, c.prefix)
			}
		}
	}
	// The ordering that closes the leak: DNS is refused above the local network
	// and below the tunnel, so a lookup reaches the router only through the
	// tunnel, and the engines still resolve servers on their own.
	if !(wfpWeightApps > wfpWeightTunnel && wfpWeightTunnel > wfpWeightNoDNS && wfpWeightNoDNS > wfpWeightLAN && wfpWeightLAN > wfpWeightBlockAll) {
		t.Errorf("weights out of order")
	}
}

func TestProxyBlockHasNoTunnelAndLANFollowsTheSetting(t *testing.T) {
	specs := blockPolicy(BlockOptions{Apps: []string{`C:\x\Vair.exe`}, LAN: false})
	for _, s := range specs {
		if len(s.conds) > 0 && s.conds[0].field == fwpmConditionIPLocalInterface {
			t.Errorf("a proxy block let a tunnel interface through: %q", s.name)
		}
		if s.weight == wfpWeightLAN {
			t.Errorf("the local network was let through with LAN blocking on: %q", s.name)
		}
	}
	if len(specs) > MaxFilters {
		t.Errorf("%d filters, more than the %d reserved keys", len(specs), MaxFilters)
	}
}

func TestPrefixMask(t *testing.T) {
	for _, c := range []struct {
		bits int
		want uint32
	}{{0, 0}, {8, 0xff000000}, {12, 0xfff00000}, {16, 0xffff0000}, {32, 0xffffffff}} {
		if got := prefixMask4(c.bits); got != c.want {
			t.Errorf("/%d = %#x, want %#x", c.bits, got, c.want)
		}
	}
	p := netip.MustParsePrefix("172.16.0.0/12")
	if condRemotePrefix(p).kind != fwpV4AddrMask || condRemotePrefix(netip.MustParsePrefix("fc00::/7")).kind != fwpV6AddrMask {
		t.Errorf("address family picked the wrong condition type")
	}
}

// The block holds both ways: what may not go out may not be reached from
// outside either, and the doors are the same ones.
func TestTheBlockHoldsInboundToo(t *testing.T) {
	specs := blockPolicy(BlockOptions{Tunnel: 9, Apps: []string{`C:\vair\Vair.exe`, `C:\vair\bin\sing-box.exe`}, LAN: true})
	for _, layer := range []windows.GUID{fwpmLayerALEAuthRecvAcceptV4, fwpmLayerALEAuthRecvAcceptV6} {
		var blockAll, loop, tunnel, dhcp, lan bool
		apps := 0
		for _, s := range specs {
			if s.layer != layer {
				continue
			}
			switch {
			case s.action == fwpActionBlock && len(s.conds) == 0:
				blockAll = s.weight == wfpWeightBlockAll
			case s.weight == wfpWeightLoopback:
				loop = true
			case s.weight == wfpWeightApps:
				apps++
			case s.weight == wfpWeightTunnel:
				tunnel = s.conds[0].u64 == 9
			case s.weight == wfpWeightDHCP:
				dhcp = true
			case s.weight == wfpWeightLAN:
				lan = true
			case s.weight == wfpWeightNoDNS:
				t.Errorf("a DNS rule on the inbound layer: %q", s.name)
			}
		}
		if !blockAll || !loop || apps != 2 || !tunnel || !dhcp || !lan {
			t.Errorf("inbound layer %v: block-all %v loopback %v apps %d tunnel %v dhcp %v lan %v", layer, blockAll, loop, apps, tunnel, dhcp, lan)
		}
	}
	if len(specs) > MaxFilters {
		t.Errorf("%d filters, more than the %d reserved keys", len(specs), MaxFilters)
	}
	// IPv6 sent around the tunnel stays out of the block in this direction too.
	for _, s := range blockPolicy(BlockOptions{Tunnel: 9, V6Around: true}) {
		if s.layer == fwpmLayerALEAuthRecvAcceptV6 {
			t.Fatalf("inbound IPv6 blocked although it goes around the Tunnel: %q", s.name)
		}
	}
}

// What the machine passes on for others goes into the tunnel or comes out of it;
// without a tunnel nothing does. The local network is no exception, allowed or
// not: the layer sees no ports, so the router's DNS would be open with it. The
// largest policy there is fits the reserved keys.
func TestTheBlockHoldsWhatIsForwarded(t *testing.T) {
	apps := []string{`C:\vair\bin\sing-box.exe`, `C:\vair\bin\xray.exe`, `C:\vair\Vair.exe`}
	forwarded := func(o BlockOptions, layer windows.GUID) (block bool, permits []wfpFilterSpec) {
		for _, s := range blockPolicy(o) {
			if s.layer != layer {
				continue
			}
			if s.action == fwpActionBlock {
				block = len(s.conds) == 0 && s.weight == wfpWeightBlockAll
			} else {
				permits = append(permits, s)
			}
		}
		return block, permits
	}
	for _, layer := range []windows.GUID{fwpmLayerIPForwardV4, fwpmLayerIPForwardV6} {
		block, permits := forwarded(BlockOptions{Tunnel: 9, Apps: apps, LAN: true}, layer)
		if !block || len(permits) != 2 {
			t.Fatalf("%v: block-all %v, %d permits", layer, block, len(permits))
		}
		for i, field := range []windows.GUID{fwpmConditionIPForwardInterface, fwpmConditionIPLocalInterface} {
			if c := permits[i].conds; len(c) != 1 || c[0].field != field || c[0].u64 != 9 {
				t.Errorf("%q does not name the tunnel", permits[i].name)
			}
		}
		if block, permits := forwarded(BlockOptions{Apps: apps, LAN: true}, layer); !block || len(permits) != 0 {
			t.Errorf("%v: with no tunnel: block-all %v, %d permits", layer, block, len(permits))
		}
	}
	if block, permits := forwarded(BlockOptions{Tunnel: 9, V6Around: true}, fwpmLayerIPForwardV6); block || len(permits) != 0 {
		t.Error("forwarded IPv6 is held although IPv6 goes around the tunnel")
	}
	most := BlockOptions{Tunnel: 9, Apps: apps, LAN: true, Bypass: Bypass{TCP: []PortRange{{443, 443}}, UDP: []PortRange{{443, 443}}}}
	if n := len(blockPolicy(most)); n > MaxFilters {
		t.Errorf("the largest policy has %d filters, more than the %d reserved keys", n, MaxFilters)
	}
}

// "IPv6 around the tunnel" is a choice to send v6 outside it. The tunnel's
// block keeps it — v4 is held in, v6 is left alone except for DNS — and the
// fixed keys of the persistent block stay where they were.
func TestIPv6AroundTheTunnelIsLeftOutOfTheTunnelsBlock(t *testing.T) {
	specs := blockPolicy(BlockOptions{Tunnel: 7, Apps: []string{`C:\x\Vair.exe`}, LAN: true, V6Around: true})
	v4, v6 := policyFilters(specs, "v4"), policyFilters(specs, "v6")
	if _, ok := v4["Vair: block everything else (IPv4)"]; !ok {
		t.Fatal("v4 is not held in")
	}
	if _, ok := v6["Vair: block everything else (IPv6)"]; ok {
		t.Fatal("v6 is blocked although the user sent it around the tunnel")
	}
	if _, ok := v6["Vair: no DNS outside the tunnel (IPv6)"]; !ok {
		t.Error("DNS over v6 was let out along with the rest of v6")
	}
	for _, s := range specs {
		if s.key == FilterKey(1) {
			t.Errorf("%q took the key of the v6 block-all — the persistent block's presence check reads that key", s.name)
		}
	}
}
