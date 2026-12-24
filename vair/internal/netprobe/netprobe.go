// Package netprobe is one question to the network and what became of it: an HTTP
// request followed step by step, and a DNS query for an address with its
// answer read. Whoever asks sends it by the path of their choosing.
package netprobe

import (
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/http/httptrace"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Trace follows one check request through its steps, so that a failure
// can say where it stopped. "No traffic" covered four different faults: a name
// that never resolves (a DNS client or a DNS filter that holds the query), a
// connection that never completes (something that drops it before it reaches
// the tunnel), a TLS handshake nobody answers, and a server that answers with
// an error. Each has a different culprit, and the log could not tell them
// apart.
//
// The callbacks run on the transport's goroutines — the dial is one of its
// own, and several connection attempts can overlap — hence the lock.
type Trace struct {
	// ViaProxy: the request goes to a local proxy, so the connection the trace
	// sees is the one to that proxy, not to the check address.
	ViaProxy bool

	mu                 sync.Mutex
	host               string
	dnsStart, dnsDone  time.Time
	dnsAddr            string
	dnsErr             error
	connAddr           string
	connStart, connEnd time.Time
	connErr            error
	tlsStart, tlsEnd   time.Time
	tlsErr             error
	reused             bool
	wrote              bool
}

func (p *Trace) ClientTrace() *httptrace.ClientTrace {
	at := func(f func(now time.Time)) {
		now := time.Now()
		p.mu.Lock()
		f(now)
		p.mu.Unlock()
	}
	return &httptrace.ClientTrace{
		DNSStart: func(i httptrace.DNSStartInfo) {
			at(func(now time.Time) { p.host, p.dnsStart = i.Host, now })
		},
		DNSDone: func(i httptrace.DNSDoneInfo) {
			at(func(now time.Time) {
				p.dnsDone, p.dnsErr = now, i.Err
				if len(i.Addrs) > 0 {
					p.dnsAddr = i.Addrs[0].String()
				}
			})
		},
		ConnectStart: func(_, addr string) {
			at(func(now time.Time) {
				if p.connStart.IsZero() {
					p.connStart = now
				}
				p.connAddr = addr
			})
		},
		ConnectDone: func(_, addr string, err error) {
			at(func(now time.Time) { p.connAddr, p.connEnd, p.connErr = addr, now, err })
		},
		TLSHandshakeStart: func() { at(func(now time.Time) { p.tlsStart = now }) },
		TLSHandshakeDone: func(_ tls.ConnectionState, err error) {
			at(func(now time.Time) { p.tlsEnd, p.tlsErr = now, err })
		},
		GotConn: func(i httptrace.GotConnInfo) {
			at(func(time.Time) { p.reused = i.Reused })
		},
		WroteRequest: func(i httptrace.WroteRequestInfo) {
			at(func(time.Time) { p.wrote = i.Err == nil })
		},
	}
}

// why says how far the request got before err, in one line for the log:
//
//	www.gstatic.com → 142.250.74.3 (0.0 s); connecting to 142.250.74.3:443: no answer within 4 s
//
// The address is the check host's, not anything of the user's.
func (p *Trace) Why(err error, limit time.Duration) string {
	p.mu.Lock()
	defer p.mu.Unlock()
	timedOut := false
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		timedOut = true
	}
	noAnswer := "no answer"
	if timedOut {
		noAnswer = "no answer within " + strconv.FormatFloat(limit.Seconds(), 'f', -1, 64) + " s"
	}
	took := func(a, b time.Time) string { return fmt.Sprintf("%.1f s", b.Sub(a).Seconds()) }
	failed := func(e error) string { return "failed: " + Short(e.Error()) }
	var steps []string
	say := func(last string) string { return strings.Join(append(steps, last), "; ") }

	if !p.dnsStart.IsZero() {
		switch {
		case p.dnsDone.IsZero():
			return say("looking up " + p.host + ": " + noAnswer)
		case p.dnsErr != nil:
			return say("looking up " + p.host + " " + failed(p.dnsErr))
		default:
			steps = append(steps, fmt.Sprintf("%s → %s (%s)", p.host, p.dnsAddr, took(p.dnsStart, p.dnsDone)))
		}
	}
	where := p.connAddr
	if p.ViaProxy {
		where = "the local proxy " + where
	}
	switch {
	case p.reused:
		steps = append(steps, "the open connection")
	case !p.connStart.IsZero() && p.connEnd.IsZero():
		return say("connecting to " + where + ": " + noAnswer)
	case p.connErr != nil:
		return say("connecting to " + where + " " + failed(p.connErr))
	case !p.connEnd.IsZero():
		steps = append(steps, fmt.Sprintf("connected to %s (%s)", where, took(p.connStart, p.connEnd)))
	}
	switch {
	case !p.tlsStart.IsZero() && p.tlsEnd.IsZero():
		return say("TLS handshake: " + noAnswer)
	case p.tlsErr != nil:
		return say("TLS handshake " + failed(p.tlsErr))
	case !p.tlsEnd.IsZero():
		steps = append(steps, fmt.Sprintf("TLS (%s)", took(p.tlsStart, p.tlsEnd)))
	}
	if p.wrote {
		if timedOut {
			return say("request sent: " + noAnswer)
		}
		return say("request sent: " + Short(err.Error()))
	}
	return say(Short(err.Error()))
}

// succeeded is the steps of a request that got its answer, ending in last.
func (p *Trace) Succeeded(last string) string {
	p.mu.Lock()
	defer p.mu.Unlock()
	took := func(a, b time.Time) string { return fmt.Sprintf("%.2f s", b.Sub(a).Seconds()) }
	var steps []string
	if !p.dnsStart.IsZero() && !p.dnsDone.IsZero() {
		steps = append(steps, fmt.Sprintf("%s → %s (%s)", p.host, p.dnsAddr, took(p.dnsStart, p.dnsDone)))
	}
	where := p.connAddr
	if p.ViaProxy {
		where = "the local proxy " + where
	}
	switch {
	case p.reused:
		steps = append(steps, "the open connection")
	case !p.connEnd.IsZero():
		steps = append(steps, fmt.Sprintf("connected to %s (%s)", where, took(p.connStart, p.connEnd)))
	}
	if !p.tlsEnd.IsZero() {
		steps = append(steps, fmt.Sprintf("TLS (%s)", took(p.tlsStart, p.tlsEnd)))
	}
	return strings.Join(append(steps, last), "; ")
}

// Short is the end of a wrapped error, where the cause is, in under 90 bytes.
func Short(s string) string {
	if idx := strings.LastIndex(s, ": "); idx >= 0 && idx < len(s)-2 {
		if tail := s[idx+2:]; len(tail) < 90 {
			return tail
		}
	}
	if len(s) > 90 {
		return s[:90]
	}
	return s
}

// The record types asked for.
const (
	TypeA    = 1
	TypeAAAA = 28
)

// Query is a DNS question for host's records of a type, recursion desired,
// id 0 (RFC 8484 recommends 0 for cacheability).
func Query(host string, typ uint16) ([]byte, error) {
	host = strings.TrimSuffix(host, ".")
	q := []byte{0, 0, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0}
	for _, label := range strings.Split(host, ".") {
		if label == "" || len(label) > 63 {
			return nil, fmt.Errorf("not a DNS name: %q", host)
		}
		q = append(q, byte(len(label)))
		q = append(q, label...)
	}
	return append(q, 0, byte(typ>>8), byte(typ), 0, 1), nil
}

var errShortDNS = errors.New("truncated DNS answer")

// ErrNoSuchHost is a server's answer that the name has no address — NXDOMAIN,
// or a name with neither an A nor an AAAA record. An answer, not a failure to get one:
// asking another resolver would only hand the name to one more party.
var ErrNoSuchHost = errors.New("no such host")

// NoSuchHost reports whether err is that answer, from DoH or plain DNS.
func NoSuchHost(err error) bool {
	var de *net.DNSError
	return errors.Is(err, ErrNoSuchHost) || (errors.As(err, &de) && de.IsNotFound)
}

// Answers reads the addresses of one type out of a DNS response.
func Answers(m []byte, want uint16) ([]net.IP, error) {
	if len(m) < 12 {
		return nil, errShortDNS
	}
	if rcode := m[3] & 0x0f; rcode == 3 {
		return nil, ErrNoSuchHost
	} else if rcode != 0 {
		return nil, fmt.Errorf("DNS error code %d", rcode)
	}
	qd, an := int(binary.BigEndian.Uint16(m[4:])), int(binary.BigEndian.Uint16(m[6:]))
	off := 12
	skipName := func() error {
		for {
			if off >= len(m) {
				return errShortDNS
			}
			l := int(m[off])
			switch {
			case l == 0:
				off++
				return nil
			case l&0xc0 == 0xc0:
				off += 2
				return nil
			default:
				off += 1 + l
			}
		}
	}
	for i := 0; i < qd; i++ {
		if err := skipName(); err != nil {
			return nil, err
		}
		off += 4
	}
	var ips []net.IP
	for i := 0; i < an; i++ {
		if err := skipName(); err != nil {
			return nil, err
		}
		if off+10 > len(m) {
			return nil, errShortDNS
		}
		typ := binary.BigEndian.Uint16(m[off:])
		rdlen := int(binary.BigEndian.Uint16(m[off+8:]))
		off += 10
		if off+rdlen > len(m) {
			return nil, errShortDNS
		}
		if typ == want && (typ == TypeA && rdlen == net.IPv4len || typ == TypeAAAA && rdlen == net.IPv6len) {
			ips = append(ips, append(net.IP(nil), m[off:off+rdlen]...))
		}
		off += rdlen
	}
	return ips, nil
}

// QueryA and AnswersA are the two for callers that want IPv4 alone; no
// address is ErrNoSuchHost there.
func QueryA(host string) ([]byte, error) { return Query(host, TypeA) }

func AnswersA(m []byte) ([]net.IP, error) {
	ips, err := Answers(m, TypeA)
	if err == nil && len(ips) == 0 {
		return nil, ErrNoSuchHost
	}
	return ips, err
}
