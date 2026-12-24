//go:build linux || darwin

package main

import "golang.org/x/sys/unix"

// echoOff stops the terminal echoing what is typed, and returns the undo and
// whether it did: it cannot when standard input is not a terminal.
func echoOff() (restore func(), hidden bool) {
	fd := int(unix.Stdin)
	t, err := unix.IoctlGetTermios(fd, ioctlGetTermios)
	if err != nil {
		return func() {}, false
	}
	quiet := *t
	quiet.Lflag &^= unix.ECHO
	if unix.IoctlSetTermios(fd, ioctlSetTermios, &quiet) != nil {
		return func() {}, false
	}
	return func() { unix.IoctlSetTermios(fd, ioctlSetTermios, t) }, true //nolint:errcheck
}
