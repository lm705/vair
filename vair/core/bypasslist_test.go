package core

import (
	"net"
	"testing"
)

// The table answers "what is talking to the internet without going through us":
// loopback is us, and so is an engine on its way to the VPN server.
func TestWhatCountsAsGoingAround(t *testing.T) {
	out := net.IPv4(203, 0, 113, 10)
	for _, tc := range []struct {
		remote  net.IP
		program string
		skip    bool
	}{
		{net.IPv4(127, 0, 0, 1), "", true},
		{net.IPv6loopback, "firefox", true},
		{nil, "firefox", true},
		{out, "sing-box", true},
		{out, "Xray.exe", true},
		{out, "vair-helper", true},
		{out, "firefox", false},
		{out, "chrome.exe", false},
		{out, "", false},
	} {
		if got := bypassSkip(tc.remote, tc.program); got != tc.skip {
			t.Errorf("bypassSkip(%v, %q) = %v, want %v", tc.remote, tc.program, got, tc.skip)
		}
	}
}
