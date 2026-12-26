package leaks

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"net"
	"net/netip"
	"time"
)

// STUN are who says which address a UDP packet came from (RFC 8489). It is what
// calls find out their own address with. The next is asked when one is silent.
var STUN = []string{"stun.cloudflare.com:3478", "stun.l.google.com:19302"}

const stunTries = 3

// stunWait is how long one answer is waited for. The tests have no time for it.
var stunWait = 1500 * time.Millisecond

// calls asks for the address seen over UDP. The port has written to the local
// network before: what may go around the VPN must not take the rest with it.
func (w Ways) calls(ctx context.Context) Finding {
	f := Finding{What: Calls, Verdict: Unknown, Why: Silent}
	carried := false
	for _, server := range STUN {
		theirs := func() (netip.Addr, error) {
			c, err := w.Server(ctx, "udp", server)
			if err != nil {
				return netip.Addr{}, err
			}
			defer c.Close()
			return stun(ctx, c)
		}
		at, direct, err := w.asApp(ctx, server)
		if err == nil {
			f.Address, f.Why = at.String(), ""
			return w.judge(f, direct, theirs)
		}
		if _, err := theirs(); err == nil {
			carried = true
		}
	}
	if !carried {
		f.Verdict, f.Why = Shut, "" // it is the server that takes no UDP
	}
	return f
}

// asApp asks a STUN server as an app would.
func (w Ways) asApp(ctx context.Context, server string) (at netip.Addr, direct bool, err error) {
	host, port, err := net.SplitHostPort(server)
	if err != nil {
		return at, false, err
	}
	names, cancel := context.WithTimeout(ctx, askTime)
	defer cancel()
	ips, err := Resolver.LookupNetIP(names, "ip4", host)
	if err != nil {
		return at, false, err
	}
	number, err := net.LookupPort("udp", port)
	if err != nil {
		return at, false, err
	}
	to := netip.AddrPortFrom(ips[0].Unmap(), uint16(number))
	c, err := net.ListenUDP("udp4", nil)
	if err != nil {
		return at, false, err
	}
	defer c.Close()
	if w.Near.Is4() {
		_, _ = c.WriteToUDPAddrPort([]byte{0}, netip.AddrPortFrom(w.Near, discard))
	}
	if at, err = stun(ctx, aimed{c, to}); err != nil {
		return at, false, err
	}
	return at, w.Direct("udp", addrPort(c.LocalAddr()), to), nil
}

// discard is a port nobody answers on, for a packet that is only to have been sent.
const discard = 9

// aimed is a socket as a connection to one place, without tying it to it.
type aimed struct {
	*net.UDPConn
	to netip.AddrPort
}

func (a aimed) Write(b []byte) (int, error) { return a.WriteToUDPAddrPort(b, a.to) }
func (a aimed) Read(b []byte) (int, error) {
	for {
		n, from, err := a.ReadFromUDPAddrPort(b)
		if err != nil || from == a.to {
			return n, err
		}
	}
}

const (
	stunBind    = 0x0001
	stunBound   = 0x0101
	stunCookie  = 0x2112a442
	stunMapped  = 0x0001
	stunXMapped = 0x0020
	stunHeader  = 20
)

// stun asks for the address a connection's packets come from.
func stun(ctx context.Context, c net.Conn) (at netip.Addr, err error) {
	ask := make([]byte, stunHeader)
	binary.BigEndian.PutUint16(ask, stunBind)
	binary.BigEndian.PutUint32(ask[4:], stunCookie)
	_, _ = rand.Read(ask[8:])
	defer context.AfterFunc(ctx, func() { _ = c.SetReadDeadline(time.Now()) })()
	answer := make([]byte, 1500)
	for range stunTries {
		if err = ctx.Err(); err != nil {
			return at, err
		}
		if _, err = c.Write(ask); err != nil {
			return at, err
		}
		_ = c.SetReadDeadline(time.Now().Add(stunWait))
		for {
			var n int
			if n, err = c.Read(answer); err != nil {
				break
			}
			if at = mapped(answer[:n], ask[4:]); at.IsValid() {
				return at, nil
			}
		}
	}
	return at, err
}

// mapped reads the address out of an answer to the question with this cookie and
// number.
func mapped(answer, asked []byte) netip.Addr {
	if len(answer) < stunHeader || binary.BigEndian.Uint16(answer) != stunBound || !bytes.Equal(answer[4:stunHeader], asked) {
		return netip.Addr{}
	}
	for rest := answer[stunHeader:]; len(rest) >= 4; {
		kind, long := binary.BigEndian.Uint16(rest), int(binary.BigEndian.Uint16(rest[2:]))
		if len(rest) < 4+long {
			break
		}
		value := rest[4 : 4+long]
		if (kind == stunMapped || kind == stunXMapped) && long >= 8 {
			address := bytes.Clone(value[4:])
			if kind == stunXMapped {
				for i := range min(len(address), len(asked)) {
					address[i] ^= asked[i]
				}
			}
			if at, ok := netip.AddrFromSlice(address); ok {
				return at.Unmap()
			}
		}
		rest = rest[min(len(rest), 4+(long+3)/4*4):] // each fills whole fours
	}
	return netip.Addr{}
}
