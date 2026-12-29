package wfp

import (
	"testing"
	"unsafe"

	"golang.org/x/sys/windows"
)

// What Windows writes into a variable arrives in it, also when the call has made the
// goroutine's stack grow, which moves it.
func TestAnAnswerArrivesAfterTheStackHasMoved(t *testing.T) {
	now := windows.NewLazySystemDLL("ntdll.dll").NewProc("NtQuerySystemTime")
	lost := 0
	for depth := range 1000 {
		done := make(chan struct{})
		go func() {
			defer close(done)
			deeper(depth, func() {
				var at int64
				if err := wfpCall("NtQuerySystemTime", now, uintptr(unsafe.Pointer(&at))); err != nil {
					t.Error(err)
				}
				if at == 0 {
					lost++
				}
			})
		}()
		<-done
	}
	if lost > 0 {
		t.Errorf("%d of 1000 answers have been lost", lost)
	}
}

//go:noinline
func deeper(n int, do func()) byte {
	var room [40]byte
	if n > 0 {
		return room[deeper(n-1, do)] // after the call, so that the frame stays
	}
	do()
	return room[n]
}
