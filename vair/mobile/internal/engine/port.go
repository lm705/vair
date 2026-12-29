package engine

import (
	"context"
	"io"
	"net"
	"net/netip"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing/common"
	"github.com/sagernet/sing/common/buf"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/common/pipe"
)

// port is a UDP port of an app, or of a device that uses the proxy, whose first
// packet went around the VPN.
//
// An app may write to many addresses from one port. sing-box has its rules look
// at the first of them alone, and sends the others the same way: after a word
// with a printer, everything the port sends would leave from the phone's own
// address. So each address is put to the rules here. One that goes the way of a
// conversation the port has already joins it, and keeps its port out there, which
// games and calls need.
//
// A port that began with the server needs none of this: whatever it writes to
// goes to the server.
type port struct {
	app   N.PacketConn
	about adapter.InboundContext // whose it is, and no address
	route func(talk *talk, about adapter.InboundContext)

	writing sync.Mutex
	shut    sync.Once

	mu    sync.Mutex
	ended bool
	live  map[*talk]struct{}
	by    map[M.Socksaddr]*talk // whose conversation an address is in
	open  map[way]*talk         // the ones others may join
}

// way is where a conversation goes, as far as its socket is concerned.
type way struct {
	out  string
	ipv6 bool
}

const (
	talksMost     = 256  // of one port, at one time
	addressesMost = 4096 // remembered for one port
	packetsMost   = 128  // that wait in one conversation
)

// newPort takes a port over from sing-box, and returns its first conversation.
func newPort(ctx context.Context, router adapter.Router, app N.PacketConn, m adapter.InboundContext, out string) *talk {
	p := &port{
		app:   app,
		about: adapter.InboundContext{Inbound: m.Inbound, InboundType: m.InboundType, Source: m.Source, User: m.User},
		route: func(t *talk, about adapter.InboundContext) {
			router.RoutePacketConnectionEx(log.ContextWithNewID(ctx), t, about, nil)
		},
		live: map[*talk]struct{}{}, by: map[M.Socksaddr]*talk{}, open: map[way]*talk{},
	}
	first := p.talk()
	first.first = true
	if joins(m) {
		p.open[way{out, m.Destination.IsIPv6()}] = first
	}
	go p.read(first)
	return first
}

// joins tells the conversations that others may share a socket with. One with a
// name behind its address has its answers translated, and one that a rule has tied
// to its address (udp_connect) sends everything there: they stay alone.
func joins(m adapter.InboundContext) bool {
	return m.Destination.IsIP() && !m.FakeIP && !m.RouteOriginalDestination.IsValid() && !m.UDPConnect
}

// read hands out what the app sends. The first packet is the one the first
// conversation was judged by.
func (p *port) read(first *talk) {
	b := buf.NewPacket()
	defer b.Release()
	for {
		b.Reset()
		to, err := p.app.ReadPacket(b)
		if err != nil {
			p.end()
			return
		}
		to = to.Unwrap()
		if first != nil {
			p.mu.Lock()
			p.by[to] = first
			p.mu.Unlock()
			first = nil
		}
		if t := p.to(to); t != nil {
			t.push(b.Bytes(), to)
		}
	}
}

// to is the conversation an address is in. A new one is the rules' to judge.
func (p *port) to(address M.Socksaddr) *talk {
	p.mu.Lock()
	defer p.mu.Unlock()
	if t := p.by[address]; t != nil && !t.over() {
		return t
	}
	if p.ended {
		return nil
	}
	if len(p.live) >= talksMost {
		var silent *talk
		for t := range p.live {
			if silent == nil || t.last.Load() < silent.last.Load() {
				silent = t
			}
		}
		delete(p.live, silent)
		go silent.Close()
	}
	if len(p.by) >= addressesMost {
		clear(p.by) // they are judged again
	}
	t := p.talk()
	t.began = address
	p.by[address] = t
	about := p.about
	about.Destination = address
	go p.route(t, about)
	return t
}

func (p *port) talk() *talk {
	t := &talk{port: p, in: make(chan packet, packetsMost), done: make(chan struct{}), late: pipe.MakeDeadline()}
	t.last.Store(time.Now().UnixNano())
	p.live[t] = struct{}{}
	return t
}

// left is a conversation that is over. The port goes with the last one.
func (p *port) left(t *talk) {
	p.mu.Lock()
	delete(p.live, t)
	last := len(p.live) == 0
	p.ended = p.ended || last
	p.mu.Unlock()
	if last {
		p.close()
	}
}

// end is when the app has closed the port, or not used it for long.
func (p *port) end() {
	p.mu.Lock()
	p.ended = true
	live := make([]*talk, 0, len(p.live))
	for t := range p.live {
		live = append(live, t)
	}
	p.mu.Unlock()
	for _, t := range live {
		_ = t.Close()
	}
	p.close()
}

func (p *port) close() { p.shut.Do(func() { _ = p.app.Close() }) }

type packet struct {
	*buf.Buffer
	to M.Socksaddr
}

// talk is what the port has with one address, or with several that go one way.
// For sing-box it is a connection like any other.
type talk struct {
	port  *port
	first bool        // of its port
	began M.Socksaddr // the address it was made for, unless it is the first
	last  atomic.Int64
	in    chan packet
	once  sync.Once
	done  chan struct{}
	late  pipe.Deadline
}

var _ N.PacketConn = (*talk)(nil)

func (t *talk) over() bool {
	select {
	case <-t.done:
		return true
	default:
		return false
	}
}

func (t *talk) push(data []byte, to M.Socksaddr) {
	if t.over() {
		return
	}
	b := buf.NewSize(len(data))
	_, _ = b.Write(data)
	t.last.Store(time.Now().UnixNano())
	select {
	case t.in <- packet{b, to}:
	default: // nobody takes them fast enough: UDP drops
		b.Release()
	}
}

// join has a conversation the rules have just judged go on in the one that goes
// the same way, if there is one. c is the conversation with the packets sing-box
// has read ahead.
func (t *talk) join(c N.PacketConn, m adapter.InboundContext, out string) bool {
	if !joins(m) {
		return false
	}
	p, w := t.port, way{out, m.Destination.IsIPv6()}
	p.mu.Lock()
	with := p.open[w]
	if with == nil || with.over() {
		p.open[w] = t
	}
	if with == nil || with == t || with.over() {
		p.mu.Unlock()
		return false
	}
	if p.by[t.began] == t {
		p.by[t.began] = with
	}
	p.mu.Unlock()
	_ = t.Close()
	b := buf.NewPacket()
	defer b.Release()
	for {
		b.Reset()
		to, err := c.ReadPacket(b)
		if err != nil {
			return true
		}
		with.push(b.Bytes(), to)
	}
}

// has says whether an address is in this conversation.
func (t *talk) has(address netip.AddrPort) bool {
	t.port.mu.Lock()
	defer t.port.mu.Unlock()
	return t.port.by[M.SocksaddrFromNetIP(address)] == t
}

// ReadPacket gives what has come before the end, and then says that it is over.
func (t *talk) ReadPacket(b *buf.Buffer) (M.Socksaddr, error) {
	take := func(p packet) (M.Socksaddr, error) {
		defer p.Release()
		_, err := b.Write(p.Bytes())
		return p.to, err
	}
	select {
	case p := <-t.in:
		return take(p)
	default:
	}
	select {
	case p := <-t.in:
		return take(p)
	case <-t.done:
		return M.Socksaddr{}, io.ErrClosedPipe
	case <-t.late.Wait():
		return M.Socksaddr{}, os.ErrDeadlineExceeded
	}
}

func (t *talk) WritePacket(b *buf.Buffer, from M.Socksaddr) error {
	if t.over() {
		b.Release()
		return io.ErrClosedPipe
	}
	t.last.Store(time.Now().UnixNano())
	t.port.writing.Lock()
	defer t.port.writing.Unlock()
	return t.port.app.WritePacket(b, from)
}

func (t *talk) Close() error {
	t.once.Do(func() {
		close(t.done)
		t.port.left(t)
	})
	return nil
}

// The tunnel waits to hear of the first conversation how it went, and lets its
// first packet go then.

func (t *talk) HandshakeSuccess() error {
	if h, ok := common.Cast[N.HandshakeSuccess](t.port.app); ok && t.first {
		return h.HandshakeSuccess()
	}
	return nil
}

func (t *talk) HandshakeFailure(err error) error {
	if h, ok := common.Cast[N.HandshakeFailure](t.port.app); ok && t.first {
		return h.HandshakeFailure(err)
	}
	return nil
}

func (t *talk) LocalAddr() net.Addr                { return t.port.app.LocalAddr() }
func (t *talk) SetDeadline(at time.Time) error     { return t.SetReadDeadline(at) }
func (t *talk) SetReadDeadline(at time.Time) error { t.late.Set(at); return nil }
func (t *talk) SetWriteDeadline(time.Time) error   { return nil }
