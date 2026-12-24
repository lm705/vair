package sysproxy

import (
	"unsafe"

	"golang.org/x/sys/windows"
)

// The dial-up, PPPoE and VPN connections made in Windows itself (its Remote
// Access Service).
//
// Each has a proxy setting of its own, and while one of them is connected
// WinINET, and with it Edge, Chrome and most programs, goes by that one and not
// by the LAN's. On a computer that gets its Internet through PPPoE the LAN
// setting alone therefore changed nothing: the program said "connected", and
// everything went out directly.

const (
	rasMaxEntryName  = 256
	rasMaxDeviceType = 16
	rasMaxDeviceName = 128
	rasMaxPath       = 260

	errorBufferTooSmall = 603
)

// rasEntryName is RASENTRYNAMEW.
type rasEntryName struct {
	size      uint32
	name      [rasMaxEntryName + 1]uint16
	flags     uint32
	phonebook [rasMaxPath + 1]uint16
}

// rasConn is RASCONNW. ras.h packs to 4 bytes, so the handle is not aligned to
// its own size.
type rasConn struct {
	size        uint32
	handle      [unsafe.Sizeof(uintptr(0)) / 4]uint32
	name        [rasMaxEntryName + 1]uint16
	deviceType  [rasMaxDeviceType + 1]uint16
	deviceName  [rasMaxDeviceName + 1]uint16
	phonebook   [rasMaxPath]uint16
	subEntry    uint32
	entry       windows.GUID
	flags       uint32
	luid        windows.LUID
	correlation windows.GUID
}

var (
	rasapi32               = windows.NewLazySystemDLL("rasapi32.dll")
	procRasEnumEntries     = rasapi32.NewProc("RasEnumEntriesW")
	procRasEnumConnections = rasapi32.NewProc("RasEnumConnectionsW")
)

// rasEntries names the connections there are, connected or not; rasActive those
// connected now. Variables for the tests.
var (
	rasEntries = func() []string {
		if procRasEnumEntries.Find() != nil {
			return nil // this Windows has no Remote Access
		}
		return rasNames(func(first *rasEntryName, bytes, n *uint32) uintptr {
			first.size = uint32(unsafe.Sizeof(*first))
			r, _, _ := procRasEnumEntries.Call(0, 0, uintptr(unsafe.Pointer(first)), uintptr(unsafe.Pointer(bytes)), uintptr(unsafe.Pointer(n)))
			return r
		}, func(e *rasEntryName) []uint16 { return e.name[:] })
	}
	rasActive = func() []string {
		if procRasEnumConnections.Find() != nil {
			return nil
		}
		return rasNames(func(first *rasConn, bytes, n *uint32) uintptr {
			first.size = uint32(unsafe.Sizeof(*first))
			r, _, _ := procRasEnumConnections.Call(uintptr(unsafe.Pointer(first)), uintptr(unsafe.Pointer(bytes)), uintptr(unsafe.Pointer(n)))
			return r
		}, func(c *rasConn) []uint16 { return c.name[:] })
	}
)

// rasNames asks call for its list, with more room when it says there is not
// enough, and returns the names in it.
func rasNames[T any](call func(first *T, bytes, n *uint32) uintptr, name func(*T) []uint16) []string {
	one := uint32(unsafe.Sizeof(*new(T)))
	buf := make([]T, 1)
	for try := 0; try < 4; try++ {
		bytes, n := uint32(len(buf))*one, uint32(0)
		switch call(&buf[0], &bytes, &n) {
		case 0:
			var names []string
			for i := range buf[:min(int(n), len(buf))] {
				names = append(names, windows.UTF16ToString(name(&buf[i])))
			}
			return names
		case errorBufferTooSmall:
			buf = make([]T, bytes/one+1)
		default:
			return nil
		}
	}
	return nil
}
