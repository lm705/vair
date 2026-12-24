//go:build windows

package main

import "golang.org/x/sys/windows"

// echoOff stops the console echoing what is typed, and returns the undo and
// whether it did: it cannot when standard input is not a console.
func echoOff() (restore func(), hidden bool) {
	h := windows.Handle(windows.Stdin)
	var mode uint32
	if windows.GetConsoleMode(h, &mode) != nil {
		return func() {}, false
	}
	if windows.SetConsoleMode(h, mode&^windows.ENABLE_ECHO_INPUT) != nil {
		return func() {}, false
	}
	return func() { windows.SetConsoleMode(h, mode) }, true //nolint:errcheck
}
