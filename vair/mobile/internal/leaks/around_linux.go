package leaks

import (
	"context"
	"errors"
	"net/netip"
	"time"

	"golang.org/x/sys/unix"
)

const (
	routers   = 3 // that may answer, one after another
	aroundFor = time.Second
)

// leave sends a packet from a socket tied to an interface, which any app may do
// since Linux 5.7, and says what came of it: Held when the system refuses, Open when
// a router on the way returns it, and Unknown when nobody does. The packet has
// nothing in it and may pass one router, then two, then three.
func leave(ctx context.Context, through string, to netip.Addr) string {
	family, level, hops, errs := unix.AF_INET, unix.IPPROTO_IP, unix.IP_TTL, unix.IP_RECVERR
	const port = 33434 // traceroute's
	var dest unix.Sockaddr = &unix.SockaddrInet4{Port: port}
	if to.Is4() {
		dest.(*unix.SockaddrInet4).Addr = to.As4()
	} else {
		family, level, hops, errs = unix.AF_INET6, unix.IPPROTO_IPV6, unix.IPV6_UNICAST_HOPS, unix.IPV6_RECVERR
		dest = &unix.SockaddrInet6{Port: port, Addr: to.As16()}
	}
	fd, err := unix.Socket(family, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return Unknown
	}
	defer unix.Close(fd)
	wait := unix.NsecToTimeval(aroundFor.Nanoseconds())
	if err := errors.Join(
		unix.SetsockoptInt(fd, level, errs, 1), // so that what a router says is an error here
		unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &wait),
	); err != nil {
		return Unknown
	}
	if unix.BindToDevice(fd, through) != nil || unix.Connect(fd, dest) != nil {
		return Held
	}
	answer := make([]byte, 100)
	for n := 1; n <= routers && ctx.Err() == nil; n++ {
		_ = unix.SetsockoptInt(fd, level, hops, n)
		if _, err := unix.Write(fd, make([]byte, 16)); err != nil {
			if n > 1 && returned(err) { // of the packet before
				return Open
			}
			return Held
		}
		if _, err := unix.Read(fd, answer); err == nil || returned(err) {
			return Open
		}
	}
	return Unknown
}

// returned tells what a router or the far end has said of a packet.
func returned(err error) bool {
	return errors.Is(err, unix.EHOSTUNREACH) || errors.Is(err, unix.ENETUNREACH) || errors.Is(err, unix.ECONNREFUSED) || errors.Is(err, unix.EPROTO)
}
