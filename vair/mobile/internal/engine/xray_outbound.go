package engine

import (
	"context"
	"io"
	"net"
	"os"
	"sync"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/outbound"
	"github.com/sagernet/sing-box/log"
	singbuf "github.com/sagernet/sing/common/buf"
	E "github.com/sagernet/sing/common/exceptions"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/service"

	"github.com/xtls/xray-core/app/routing"
	"github.com/xtls/xray-core/common/buf"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol/udp"
)

// xrayType is the outbound that hands sing-box's connections to the xray of the
// same process. On a desktop the two are separate programs and meet at a SOCKS
// port on 127.0.0.1 behind a password. A phone shows such a port to every app
// on it.
const xrayType = "xray"

type xrayOptions struct{}

type xrayOutbound struct {
	outbound.Adapter
	core *xrayCore
}

var _ adapter.Outbound = (*xrayOutbound)(nil)

func registerXray(r *outbound.Registry) {
	outbound.Register[xrayOptions](r, xrayType, func(ctx context.Context, _ adapter.Router, _ log.ContextLogger, tag string, _ xrayOptions) (adapter.Outbound, error) {
		x := service.PtrFromContext[xrayCore](ctx)
		if x == nil {
			return nil, E.New("no xray in this process")
		}
		return &xrayOutbound{outbound.NewAdapter(xrayType, tag, []string{N.NetworkTCP, N.NetworkUDP}, nil), x}, nil
	})
}

func (o *xrayOutbound) DialContext(ctx context.Context, network string, dest M.Socksaddr) (net.Conn, error) {
	switch N.NetworkName(network) {
	case N.NetworkTCP:
		return o.core.dialTCP(ctx, xrayDest(xnet.Network_TCP, dest))
	case N.NetworkUDP:
		pc, err := o.listen(ctx)
		if err != nil {
			return nil, err
		}
		return &udpTo{pc, dest}, nil
	}
	return nil, E.Extend(N.ErrUnknownNetwork, network)
}

func (o *xrayOutbound) ListenPacket(ctx context.Context, _ M.Socksaddr) (net.PacketConn, error) {
	return o.listen(ctx)
}

func (o *xrayOutbound) listen(ctx context.Context) (*xrayPackets, error) {
	ctx, d, err := o.core.dispatcher(ctx)
	if err != nil {
		return nil, err
	}
	c := &xrayPackets{ctx: ctx, in: make(chan *udp.Packet, 64), done: make(chan struct{})}
	c.dispatcher = routing.NewUDPDispatcher(d, c.receive)
	return c, nil
}

// xrayDest and singAddr are one address in each engine's words. A name stays a
// name: the server looks it up.
func xrayDest(network xnet.Network, a M.Socksaddr) xnet.Destination {
	d := xnet.Destination{Network: network, Port: xnet.Port(a.Port)}
	if a.IsIP() {
		d.Address = xnet.IPAddress(a.Unwrap().Addr.AsSlice())
	} else {
		d.Address = xnet.DomainAddress(a.Fqdn)
	}
	return d
}

func singAddr(d xnet.Destination) M.Socksaddr {
	if d.Address.Family().IsDomain() {
		return M.Socksaddr{Fqdn: d.Address.Domain(), Port: uint16(d.Port)}
	}
	return M.SocksaddrFrom(M.AddrFromIP(d.Address.IP()), uint16(d.Port)).Unwrap()
}

// xrayPackets is a UDP socket on the server's side. Unlike core.DialUDP it can
// send to a name.
type xrayPackets struct {
	ctx        context.Context
	dispatcher *routing.UDPDispatcher
	in         chan *udp.Packet

	once sync.Once
	done chan struct{}

	mu       sync.Mutex
	deadline time.Time
}

var _ N.NetPacketConn = (*xrayPackets)(nil)

func (c *xrayPackets) receive(_ context.Context, p *udp.Packet) {
	select {
	case <-c.done:
		p.Payload.Release()
	case c.in <- p:
	default: // nobody is reading fast enough: UDP drops
		p.Payload.Release()
	}
}

func (c *xrayPackets) next() (*udp.Packet, error) {
	c.mu.Lock()
	until := c.deadline
	c.mu.Unlock()
	var late <-chan time.Time
	if !until.IsZero() {
		t := time.NewTimer(time.Until(until))
		defer t.Stop()
		late = t.C
	}
	select {
	case p := <-c.in:
		return p, nil
	case <-c.done:
		return nil, io.EOF
	case <-late:
		return nil, os.ErrDeadlineExceeded
	}
}

func (c *xrayPackets) ReadPacket(b *singbuf.Buffer) (M.Socksaddr, error) {
	p, err := c.next()
	if err != nil {
		return M.Socksaddr{}, err
	}
	defer p.Payload.Release()
	if _, err := b.Write(p.Payload.Bytes()); err != nil {
		return M.Socksaddr{}, err
	}
	return singAddr(p.Source), nil
}

func (c *xrayPackets) ReadFrom(b []byte) (int, net.Addr, error) {
	p, err := c.next()
	if err != nil {
		return 0, nil, err
	}
	defer p.Payload.Release()
	return copy(b, p.Payload.Bytes()), singAddr(p.Source), nil
}

func (c *xrayPackets) WritePacket(b *singbuf.Buffer, dest M.Socksaddr) error {
	defer b.Release()
	return c.send(b.Bytes(), dest)
}

func (c *xrayPackets) WriteTo(b []byte, addr net.Addr) (int, error) {
	if err := c.send(b, M.SocksaddrFromNet(addr)); err != nil {
		return 0, err
	}
	return len(b), nil
}

func (c *xrayPackets) send(b []byte, to M.Socksaddr) error {
	select {
	case <-c.done:
		return net.ErrClosed
	default:
	}
	p := buf.NewWithSize(int32(len(b)))
	if _, err := p.Write(b); err != nil {
		p.Release()
		return err
	}
	dest := xrayDest(xnet.Network_UDP, to)
	p.UDP = &dest
	return c.dispatcher.Dispatch(c.ctx, dest, p)
}

func (c *xrayPackets) Close() error {
	c.once.Do(func() {
		close(c.done)
		_ = c.dispatcher.Close()
	})
	return nil
}

func (c *xrayPackets) LocalAddr() net.Addr { return M.Socksaddr{} }

func (c *xrayPackets) SetDeadline(t time.Time) error { return c.SetReadDeadline(t) }

func (c *xrayPackets) SetReadDeadline(t time.Time) error {
	c.mu.Lock()
	c.deadline = t
	c.mu.Unlock()
	return nil
}

func (c *xrayPackets) SetWriteDeadline(time.Time) error { return nil }

// udpTo is the same socket with one address to talk to.
type udpTo struct {
	*xrayPackets
	to M.Socksaddr
}

func (c *udpTo) Read(b []byte) (int, error) {
	n, _, err := c.ReadFrom(b)
	return n, err
}

func (c *udpTo) Write(b []byte) (int, error) { return c.WriteTo(b, c.to) }

func (c *udpTo) RemoteAddr() net.Addr { return c.to }
