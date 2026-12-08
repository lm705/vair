//go:build linux

package dpirun

import (
	"os"
	"strings"
)

// The kernel's switch: 0 off, 1 on (with a random offset per connection, the
// default), 2 on without the offset. Linux has them on unless someone turned
// them off; then they are turned on as 1, the default, and back to 0 after.
const tcpTSSysctl = "/proc/sys/net/ipv4/tcp_timestamps"

func tcpTimestampsOn() (bool, error) {
	b, err := os.ReadFile(tcpTSSysctl)
	if err != nil {
		return false, err
	}
	return strings.TrimSpace(string(b)) != "0", nil
}

func setTCPTimestamps(on bool) error {
	v := "0\n"
	if on {
		v = "1\n"
	}
	return os.WriteFile(tcpTSSysctl, []byte(v), 0o644)
}
