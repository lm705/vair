package engine

import (
	"golang.org/x/sys/unix"
)

// takeTun names the tunnel behind a descriptor and makes a second descriptor of
// it for the engine.
func takeTun(fd int) (name string, own int, err error) {
	ifr, err := unix.NewIfreq("")
	if err != nil {
		return "", 0, err
	}
	if err := unix.IoctlIfreq(fd, unix.TUNGETIFF, ifr); err != nil {
		return "", 0, err
	}
	own, err = unix.FcntlInt(uintptr(fd), unix.F_DUPFD_CLOEXEC, 0)
	return ifr.Name(), own, err
}

// closeTun closes what takeTun has made, when no engine has taken it.
func closeTun(own int) { _ = unix.Close(own) }
