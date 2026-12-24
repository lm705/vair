package osutil

import "golang.org/x/sys/windows/registry"

// SystemIPv6Off: Windows has IPv6 turned off for every interface that is not
// a tunnel, the tunnel adapter included. That is DisabledComponents with bit
// 0x10 set; 0xFF, Microsoft's "disable IPv6", is the usual value.
func SystemIPv6Off() bool {
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, `SYSTEM\CurrentControlSet\Services\Tcpip6\Parameters`, registry.QUERY_VALUE)
	if err != nil {
		return false
	}
	defer k.Close()
	v, _, err := k.GetIntegerValue("DisabledComponents")
	return err == nil && v&0x10 != 0
}
