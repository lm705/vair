package osutil

import (
	"net"
	"sync"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

// tcpStateName turns the MIB state into the two words worth showing. Anything
// not established is on its way in or out and says so.
func tcpStateName(s uint32) string {
	switch s {
	case 2:
		return "listening"
	case 3:
		return "connecting"
	case 5:
		return "established"
	case 4, 6, 7, 8, 9, 10, 11:
		return "closing"
	}
	return ""
}

// TCPConns are the machine's TCP connections over IPv4 and IPv6, listening
// sockets left out: those are not a conversation. A program that goes around
// the proxy uses IPv6 as readily as IPv4.
func TCPConns() []TCPConn {
	const listen, afINet, afINet6 = 2, 2, 23
	// The port arrives with its bytes the other way round.
	port := func(p uint32) int { return int(uint16(p<<8) | uint16(p>>8&0xff)) }
	var out []TCPConn
	add := func(ip net.IP, p, state, pid uint32) {
		if state != listen {
			out = append(out, TCPConn{Remote: ip, Port: port(p), State: tcpStateName(state), Program: processNameCached(pid)})
		}
	}
	for _, r := range tableRows[tcpRowOwnerPID](tcpTable(afINet)) {
		a := r.remoteAddr
		add(net.IPv4(byte(a), byte(a>>8), byte(a>>16), byte(a>>24)), r.remotePort, r.state, r.owningPID)
	}
	for _, r := range tableRows[tcp6RowOwnerPID](tcpTable(afINet6)) {
		add(net.IP(r.remoteAddr[:]), r.remotePort, r.state, r.owningPID)
	}
	return out
}

// MIB_TCP6ROW_OWNER_PID, in the order the API returns it.
type tcp6RowOwnerPID struct {
	localAddr     [16]byte
	localScopeID  uint32
	localPort     uint32
	remoteAddr    [16]byte
	remoteScopeID uint32
	remotePort    uint32
	state         uint32
	owningPID     uint32
}

// tcpTable returns GetExtendedTcpTable's answer for one address family, or nil.
// The table can grow between asking its size and reading it, so a buffer that
// turns out too small is tried again at the new size.
func tcpTable(af uintptr) []byte {
	const (
		tcpTableOwnerPIDAll   = 5
		errInsufficientBuffer = 122
	)
	proc := windows.NewLazySystemDLL("iphlpapi.dll").NewProc("GetExtendedTcpTable")
	var size uint32
	r, _, _ := proc.Call(0, uintptr(unsafe.Pointer(&size)), 0, af, tcpTableOwnerPIDAll, 0)
	for try := 0; try < 3 && r == errInsufficientBuffer && size > 0; try++ {
		size += 4 << 10
		buf := make([]byte, size)
		r, _, _ = proc.Call(uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&size)), 0, af, tcpTableOwnerPIDAll, 0)
		if r == 0 {
			return buf
		}
	}
	return nil
}

// tableRows reads the rows of a MIB_*TABLE_OWNER_PID: a count, then the rows.
func tableRows[T any](buf []byte) []T {
	if len(buf) < 4 {
		return nil
	}
	n := *(*uint32)(unsafe.Pointer(&buf[0]))
	var zero T
	rowSize := unsafe.Sizeof(zero)
	out := make([]T, 0, n)
	for i := uint32(0); i < n; i++ {
		off := unsafe.Sizeof(uint32(0)) + uintptr(i)*rowSize
		if off+rowSize > uintptr(len(buf)) {
			break
		}
		out = append(out, *(*T)(unsafe.Pointer(&buf[off])))
	}
	return out
}

// processNameCached keeps pid → name for a few seconds. The table is read once
// a second and most of the pids in it are the same ones as last time; opening
// every process again each round is the expensive half of this.
var procNameCache = struct {
	sync.Mutex
	m    map[uint32]string
	when time.Time
}{m: map[uint32]string{}}

func processNameCached(pid uint32) string {
	procNameCache.Lock()
	defer procNameCache.Unlock()
	if time.Since(procNameCache.when) > 5*time.Second {
		procNameCache.m = map[uint32]string{}
		procNameCache.when = time.Now()
	}
	if n, ok := procNameCache.m[pid]; ok {
		return n
	}
	n := processName(pid)
	procNameCache.m[pid] = n
	return n
}
