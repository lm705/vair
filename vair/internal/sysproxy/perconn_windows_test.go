//go:build windows

package sysproxy

import (
	"testing"
	"unsafe"
)

// The structures are handed to WinINET by address, so their layout is the C
// one or the call reads garbage. Only reading is tried here: the test runs on
// a real desktop, and its proxy setting is not the test's to change.
func TestPerConnectionOptionsMatchWinINET(t *testing.T) {
	want := map[uintptr][2]uintptr{8: {32, 16}, 4: {20, 12}}[unsafe.Sizeof(uintptr(0))]
	if got := unsafe.Sizeof(perConnOptionList{}); got != want[0] {
		t.Errorf("option list is %d bytes, want %d", got, want[0])
	}
	if got := unsafe.Sizeof(perConnOption{}); got != want[1] {
		t.Errorf("option is %d bytes, want %d", got, want[1])
	}
	cur, err := queryPerConn(lan)
	if err != nil {
		t.Fatal(err)
	}
	if cur.flags&proxyTypeDirect == 0 {
		t.Errorf("flags %#x: a LAN connection always has the direct bit", cur.flags)
	}
}
