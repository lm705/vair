package engine

import (
	"context"
	"net"

	"vair/mobile/internal/keeper"

	"github.com/sagernet/sing-box/adapter"
	tun "github.com/sagernet/sing-tun"
	"github.com/sagernet/sing/common"
	"github.com/sagernet/sing/common/bufio"
	N "github.com/sagernet/sing/common/network"
)

// tracker sits in sing-box, which has the traffic of both engines, before it is
// encrypted: what comes back here a site has sent. It shows the traffic of the
// apps with the server to the keeper, and all of it to the table. It is also where
// a UDP port that goes around the VPN is taken apart (port.go).
type tracker struct {
	pulse  *keeper.Pulse
	table  *table
	router adapter.Router
}

var _ adapter.ConnectionTracker = tracker{}

// begin notes a connection, and says how to count what it sends and receives.
func (t tracker) begin(m adapter.InboundContext, rule adapter.Rule, out adapter.Outbound) (e *entry, sent, received N.CountFunc) {
	e = t.table.open(m, rule, out.Tag() != serverTag)
	if e.Direct {
		return e, func(n int64) { e.up.Add(n) }, func(n int64) { e.down.Add(n) }
	}
	// Opening one counts as sending: with a protocol that waits for the server
	// before it takes a byte, there are no bytes when the server is gone.
	t.pulse.Sent(0)
	pushes := m.Network == N.NetworkTCP
	return e, func(n int64) {
		if pushes {
			t.pulse.Pushed.Add(n)
		}
		t.pulse.Sent(n)
		e.up.Add(n)
	}, func(n int64) { t.pulse.Received(n); e.down.Add(n) }
}

func (t tracker) RoutedConnection(_ context.Context, c net.Conn, m adapter.InboundContext, rule adapter.Rule, out adapter.Outbound) net.Conn {
	e, sent, received := t.begin(m, rule, out)
	return &conn{bufio.NewCounterConn(c, []N.CountFunc{sent}, []N.CountFunc{received}), t.table, e}
}

func (t tracker) RoutedPacketConnection(ctx context.Context, c N.PacketConn, m adapter.InboundContext, rule adapter.Rule, out adapter.Outbound) N.PacketConn {
	if one, ok := common.Cast[*talk](c); ok {
		if one.join(c, m, out.Tag()) {
			return one // it is over, and sing-box drops it
		}
	} else if out.Tag() != serverTag {
		c = newPort(ctx, t.router, c, m, out.Tag())
	}
	e, sent, received := t.begin(m, rule, out)
	if one, ok := common.Cast[*talk](c); ok {
		t.table.mu.Lock()
		e.talk = one
		t.table.mu.Unlock()
	}
	return &packets{bufio.NewCounterPacketConn(c, []N.CountFunc{sent}, []N.CountFunc{received}), t.table, e}
}

// RoutedFlow is for the packets WireGuard takes as they are.
func (t tracker) RoutedFlow(_ context.Context, m adapter.InboundContext, rule adapter.Rule, out adapter.Outbound) tun.FlowTracker {
	e, sent, received := t.begin(m, rule, out)
	return &flow{t.table, e, sent, received}
}

// These note the end. sing-box looks through them for a shorter way to copy what
// they carry.

type conn struct {
	N.ExtendedConn
	table *table
	entry *entry
}

func (c *conn) Close() error          { c.table.close(c.entry); return c.ExtendedConn.Close() }
func (c *conn) Upstream() any         { return c.ExtendedConn }
func (*conn) ReaderReplaceable() bool { return true }
func (*conn) WriterReplaceable() bool { return true }

type packets struct {
	N.PacketConn
	table *table
	entry *entry
}

func (c *packets) Close() error          { c.table.close(c.entry); return c.PacketConn.Close() }
func (c *packets) Upstream() any         { return c.PacketConn }
func (*packets) ReaderReplaceable() bool { return true }
func (*packets) WriterReplaceable() bool { return true }

type flow struct {
	table          *table
	entry          *entry
	sent, received N.CountFunc
}

func (*flow) AttachFlow(tun.FlowHandle)       {}
func (f *flow) CountForward(n int)            { f.sent(int64(n)) }
func (f *flow) CountReverse(n int)            { f.received(int64(n)) }
func (*flow) FlowEstablished()                {}
func (f *flow) CloseFlow(tun.FlowCloseReason) { f.table.close(f.entry) }
