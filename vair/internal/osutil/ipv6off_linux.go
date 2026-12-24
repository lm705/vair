package osutil

import (
	"os"
	"strings"
)

// SystemIPv6Off: the kernel runs no IPv6 (booted with ipv6.disable=1, so
// /proc/net/if_inet6 is missing), or IPv6 is switched off for every interface
// and for the ones still to come, the tunnel among them.
func SystemIPv6Off() bool {
	if _, err := os.Stat("/proc/net/if_inet6"); os.IsNotExist(err) {
		return true
	}
	return sysctlIsOne("/proc/sys/net/ipv6/conf/all/disable_ipv6") && sysctlIsOne("/proc/sys/net/ipv6/conf/default/disable_ipv6")
}

func sysctlIsOne(path string) bool {
	b, err := os.ReadFile(path)
	return err == nil && strings.TrimSpace(string(b)) == "1"
}
