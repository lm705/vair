package osutil

import (
	"errors"
	"net/netip"
	"unsafe"

	"golang.org/x/sys/windows"
)

// MIB_UDPROW_OWNER_MODULE and its fellow for IPv6.
type udpRowOwnerModule struct {
	localAddr [4]byte
	localPort uint32
	owningPID uint32
	created   int64
	flags     uint32
	module    [16]uint64
}

type udp6RowOwnerModule struct {
	localAddr    [16]byte
	localScopeID uint32
	localPort    uint32
	owningPID    uint32
	created      int64
	flags        uint32
	module       [16]uint64
}

var getExtendedUDPTable = windows.NewLazySystemDLL("iphlpapi.dll").NewProc("GetExtendedUdpTable")

// udpTable reads one family's table into buf, which it returns, longer if need be.
func udpTable(buf []byte, af uintptr) ([]byte, error) {
	const (
		udpTableOwnerModule   = 2
		errInsufficientBuffer = 122
	)
	for range 5 {
		size := uint32(len(buf))
		r, _, _ := getExtendedUDPTable.Call(uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&size)), 0, af, udpTableOwnerModule, 0)
		if r == 0 {
			return buf, nil
		}
		if r != errInsufficientBuffer {
			return buf, windows.Errno(r)
		}
		buf = make([]byte, size+size/2)
	}
	return buf, errors.New("the table of UDP ports keeps growing")
}

// UDPHolders are the UDP sockets that have one of the ports, as they are at some
// moment after the call.
func UDPHolders(ports map[uint16]bool) ([]UDPHolder, error) {
	var out []UDPHolder
	buf := make([]byte, 64<<10)
	add := func(ip netip.Addr, port uint32, created int64, pid uint32) {
		// The port arrives with its bytes the other way round.
		if p := uint16(port<<8) | uint16(port>>8&0xff); ports[p] && !ip.IsLoopback() {
			out = append(out, UDPHolder{Local: netip.AddrPortFrom(ip, p), ID: uint64(created), PID: pid})
		}
	}
	buf, err := udpTable(buf, windows.AF_INET)
	if err != nil {
		return nil, err
	}
	rowsInPlace(buf, func(r *udpRowOwnerModule) { add(netip.AddrFrom4(r.localAddr), r.localPort, r.created, r.owningPID) })
	if buf, err = udpTable(buf, windows.AF_INET6); err != nil {
		return nil, err
	}
	rowsInPlace(buf, func(r *udp6RowOwnerModule) { add(netip.AddrFrom16(r.localAddr), r.localPort, r.created, r.owningPID) })
	return out, nil
}

// rowsInPlace goes over the rows of a table that has 8-byte fields: the rows begin
// where such a field may.
func rowsInPlace[T any](buf []byte, each func(*T)) {
	var row T
	n, size := int(*(*uint32)(unsafe.Pointer(&buf[0]))), int(unsafe.Sizeof(row))
	for off := 8; n > 0 && off+size <= len(buf); off, n = off+size, n-1 {
		each((*T)(unsafe.Pointer(&buf[off])))
	}
}

// Program is the file the socket's process runs, "" when the system does not say.
func (h UDPHolder) Program() string {
	p, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, h.PID)
	if err != nil {
		return ""
	}
	defer windows.CloseHandle(p) //nolint:errcheck
	buf := make([]uint16, windows.MAX_LONG_PATH)
	size := uint32(len(buf))
	if windows.QueryFullProcessImageName(p, 0, &buf[0], &size) != nil {
		return ""
	}
	return windows.UTF16ToString(buf[:size])
}
