package dpirun

import (
	"testing"

	"vair/helper/wfp"
)

// What a winws2 command line captures, as the kill-switch's blocks take it.
func TestCaptureOfReadsTheEnginesCapture(t *testing.T) {
	b := captureOf([]string{
		"--lua-init=@lua/zapret-lib.lua",
		"--wf-tcp-out=80,443,2053-2096",
		"--wf-udp-out=443,50000-50100",
		"--filter-tcp=8443",
		"--new",
	})
	// A profile's own port is where the engine may send what it takes (a real
	// line has it in --wf-tcp-out too, BuildWinwsArgs merges it).
	wantTCP := []wfp.PortRange{{Lo: 80, Hi: 80}, {Lo: 443, Hi: 443}, {Lo: 2053, Hi: 2096}, {Lo: 8443, Hi: 8443}}
	wantUDP := []wfp.PortRange{{Lo: 443, Hi: 443}, {Lo: 50000, Hi: 50100}}
	if !equalRanges(b.TCP, wantTCP) || !equalRanges(b.UDP, wantUDP) {
		t.Errorf("capture = %+v", b)
	}
	// A capture by content passes its ports on: the voice profile's Discord IP
	// discovery; a match on the STUN cookie alone names none.
	b = captureOf([]string{
		"--wf-udp-out=443",
		"--wf-raw-part=outbound and ip and (udp.DstPort>=50000 and udp.DstPort<=50099 or udp.DstPort>=19294 and udp.DstPort<=19344) and udp.PayloadLength=74",
		"--wf-raw-part=outbound and udp.PayloadLength>=20 and udp.Payload32[1]=0x2112A442 and udp.Payload[0]<0x40",
	})
	wantUDP = []wfp.PortRange{{Lo: 443, Hi: 443}, {Lo: 50000, Hi: 50099}, {Lo: 19294, Hi: 19344}}
	if !equalRanges(b.UDP, wantUDP) || len(b.TCP) != 0 {
		t.Errorf("capture with raw parts = %+v", b)
	}
	// The UDP VPN servers' handshakes are captured by shape whatever their port;
	// their profiles' ports are where the engine sends what it takes.
	b = captureOf([]string{
		"--wf-udp-out=443",
		"--wf-raw-part=outbound and udp and (ip.DstAddr=203.0.113.9) and (udp.PayloadLength=148 and udp.Payload[0]=0x01)",
		"--filter-udp=2408,20000-30000",
	})
	wantUDP = []wfp.PortRange{{Lo: 443, Hi: 443}, {Lo: 2408, Hi: 2408}, {Lo: 20000, Hi: 30000}}
	if !equalRanges(b.UDP, wantUDP) || len(b.TCP) != 0 {
		t.Errorf("capture with the UDP servers = %+v", b)
	}
	if b := captureOf(nil); len(b.TCP) != 0 || len(b.UDP) != 0 {
		t.Errorf("capture of nothing = %+v", b)
	}
}

func equalRanges(a, b []wfp.PortRange) bool {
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
