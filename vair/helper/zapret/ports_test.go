package zapret

import "testing"

// The ports a capture by content names, for the kill-switch's blocks.
func TestRawPartPorts(t *testing.T) {
	cases := []struct {
		expr     string
		tcp, udp []PortRange
	}{
		{"outbound and ip and (udp.DstPort>=50000 and udp.DstPort<=50099 or udp.DstPort>=19294 and udp.DstPort<=19344) and udp.PayloadLength=74",
			nil, []PortRange{{50000, 50099}, {19294, 19344}}},
		{"outbound and udp.DstPort==3478 and udp.PayloadLength>=20", nil, []PortRange{{3478, 3478}}},
		{"outbound and tcp.DstPort=8443", []PortRange{{8443, 8443}}, nil},
		// No port named: a match on the STUN cookie alone.
		{"outbound and udp.PayloadLength>=20 and udp.Payload32[1]=0x2112A442", nil, nil},
		// A negation names ports it does not catch.
		{"outbound and not udp.DstPort==53", nil, nil},
		{"outbound and !(udp.DstPort>=1 and udp.DstPort<=1023)", nil, nil},
		// A range across two protocols is not a range.
		{"tcp.DstPort>=1 and udp.DstPort<=9", nil, nil},
	}
	for _, c := range cases {
		tcp, udp := RawPartPorts(c.expr)
		if !samePorts(tcp, c.tcp) || !samePorts(udp, c.udp) {
			t.Errorf("RawPartPorts(%q) = %v %v, want %v %v", c.expr, tcp, udp, c.tcp, c.udp)
		}
	}
}

func samePorts(a, b []PortRange) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}
