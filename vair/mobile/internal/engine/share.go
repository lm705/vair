package engine

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"vair/internal/enginecfg"
	"vair/mobile/internal/phone"
	"vair/mobile/internal/settings"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/inbound"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing/common/auth"
	"github.com/sagernet/sing/common/buf"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/protocol/http"
	"github.com/sagernet/sing/protocol/socks"
	"github.com/sagernet/sing/protocol/socks/socks4"
	"github.com/sagernet/sing/protocol/socks/socks5"
	"github.com/sagernet/sing/service"
)

// The proxy, HTTP and SOCKS at one port, through which the other devices of the
// phone's network use its VPN. It listens at the phone's own addresses in the
// networks other devices are in and at no other: one of a mobile operator would
// have it open to strangers. Those addresses come and go with the networks, and a
// listener of sing-box's stays where it was put, so this one is Vair's.
const (
	shareType = "share"
	shareTag  = "share"
)

const (
	shareLook    = 15 * time.Second // Android says nothing of a hotspot that was turned on
	shareWait    = 10 * time.Second // for a device to say what it wants
	shareUnknown = 256              // devices that have not said it yet; more are turned away
	shareRest    = time.Second      // after a device that could not be let in
	shareSilence = 5 * time.Minute  // before a UDP conversation is over
)

type shareOptions struct {
	Port int    `json:"port"`
	User string `json:"user,omitempty"`
	Pass string `json:"pass,omitempty"`
}

type share struct {
	inbound.Adapter
	ctx    context.Context
	router adapter.Router
	phone  *phone.Phone
	port   int
	login  *auth.Authenticator // nil lets anybody in

	unknown atomic.Int32 // the devices that have not said what they want

	mu      sync.Mutex
	at      map[netip.Addr]net.Listener // nil when it is over
	problem string
}

func registerShare(r *inbound.Registry) {
	inbound.Register[shareOptions](r, shareType, func(ctx context.Context, router adapter.Router, _ log.ContextLogger, tag string, o shareOptions) (adapter.Inbound, error) {
		s := &share{Adapter: inbound.NewAdapter(shareType, tag), ctx: ctx, router: router, phone: service.PtrFromContext[phone.Phone](ctx), port: o.Port}
		if o.Pass != "" {
			s.login = auth.NewAuthenticator([]auth.User{{Username: o.User, Password: o.Pass}})
		}
		return s, nil
	})
}

func (s *share) Start(stage adapter.StartStage, scope *adapter.Scope) error {
	if stage != adapter.StartStateStarted {
		return nil
	}
	s.at = map[netip.Addr]net.Listener{}
	over := make(chan struct{})
	moved := make(chan struct{}, 1)
	forget := s.phone.Watch(func() {
		select {
		case moved <- struct{}{}:
		default:
		}
	})
	s.look()
	go func() {
		again := time.NewTicker(shareLook)
		defer again.Stop()
		for {
			select {
			case <-over:
				return
			case <-moved:
			case <-again.C:
			}
			s.look()
		}
	}()
	scope.Add(func() error {
		forget()
		close(over)
		s.mu.Lock()
		defer s.mu.Unlock()
		for _, l := range s.at {
			_ = l.Close()
		}
		s.at = nil
		return nil
	})
	return nil
}

// look listens where the phone can be reached now, and nowhere else.
func (s *share) look() {
	now, err := s.phone.LocalAddresses()
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.at == nil {
		return
	}
	for a, l := range s.at {
		if !slices.Contains(now, a) {
			_ = l.Close()
			delete(s.at, a)
		}
	}
	for _, a := range now {
		if s.at[a] != nil {
			continue
		}
		var l net.Listener
		if l, err = net.Listen("tcp4", netip.AddrPortFrom(a, uint16(s.port)).String()); err == nil {
			s.at[a] = l
			go s.accept(l)
		}
	}
	problem := ""
	if err != nil {
		problem = "the port " + strconv.Itoa(s.port) + " could not be opened"
	}
	if problem != "" && problem != s.problem {
		s.phone.Log("error", "%s: %s", problem, phone.Nameless(err.Error()))
	}
	s.problem = problem
}

// where are the addresses it listens at, and what is wrong.
func (s *share) where() (at []string, problem string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for a := range s.at {
		at = append(at, a.String())
	}
	slices.Sort(at)
	return at, s.problem
}

func (s *share) accept(l net.Listener) {
	for {
		c, err := l.Accept()
		switch {
		case errors.Is(err, net.ErrClosed):
			return
		case err != nil: // no descriptors for now: the next may get one
			time.Sleep(shareRest)
			continue
		}
		if s.unknown.Add(1) > shareUnknown {
			s.unknown.Add(-1)
			_ = c.Close()
			continue
		}
		go s.serve(c)
	}
}

// serve finds out what a device wants. Why one is refused is said to nobody:
// sing's error has the password in it that was tried.
func (s *share) serve(c net.Conn) {
	named := sync.OnceFunc(func() { s.unknown.Add(-1) })
	defer named()
	from := M.SocksaddrFromNet(c.RemoteAddr()).Unwrap()
	if !phone.Near(from.Addr) {
		_ = c.Close()
		return
	}
	ctx := log.ContextWithNewID(s.ctx)
	_ = c.SetDeadline(time.Now().Add(shareWait))
	known := func() {
		_ = c.SetDeadline(time.Time{})
		named()
	}
	about := adapter.InboundContext{Inbound: s.Tag(), InboundType: s.Type(), Source: from}
	handler := adapter.NewUpstreamHandler(about,
		func(ctx context.Context, conn net.Conn, m adapter.InboundContext, onClose N.CloseHandlerFunc) {
			known()
			s.router.RouteConnectionEx(ctx, conn, m, onClose)
		},
		func(ctx context.Context, conn N.PacketConn, m adapter.InboundContext, onClose N.CloseHandlerFunc) {
			s.router.RoutePacketConnectionEx(ctx, &outsideOnly{conn, m.Destination}, m, onClose)
		})
	reader := http.NewReader(c)
	first, err := reader.Peek(1)
	if err != nil {
		_ = c.Close()
		return
	}
	switch first[0] {
	case socks4.Version, socks5.Version:
		err = socks.HandleConnectionEx(ctx, c, reader.Reader, s.login, handler, sharePackets{s.phone, known}, shareSilence, from, nil)
	default:
		err = http.HandleConnectionEx(ctx, c, reader, s.login, handler, from, nil)
	}
	if err != nil {
		_ = c.Close()
	}
}

// sharePackets opens the UDP socket a device sends its packets to. The answers
// from it must not go into the tunnel.
type sharePackets struct {
	phone *phone.Phone
	known func() // the device has said what it wants
}

func (p sharePackets) ListenPacket(c net.ListenConfig, ctx context.Context, network, address string) (net.PacketConn, error) {
	p.known()
	c.Control = p.phone.Control
	return c.ListenPacket(ctx, network, address)
}

// outsideOnly drops the packets of a conversation that go anywhere but out: the
// rules have seen only where the first one goes.
type outsideOnly struct {
	N.PacketConn
	first M.Socksaddr
}

func (c *outsideOnly) ReadPacket(b *buf.Buffer) (M.Socksaddr, error) {
	start := b.Start()
	for {
		to, err := c.PacketConn.ReadPacket(b)
		if err != nil || to == c.first || to.IsIP() && N.IsPublicAddr(to.Unwrap().Addr) {
			return to, err
		}
		b.Resize(start, 0)
	}
}

// Shared is where the other devices find the proxy, and what is wrong with it.
func (r *Running) Shared() (at []string, problem string) {
	if i, ok := r.box.Inbound().Get(shareTag); ok {
		return i.(*share).where()
	}
	return nil, ""
}

// withShare adds the proxy and its rules to a configuration: the devices get
// where the phone's apps would, but not to the phone itself and its networks. So
// each name is looked up first, as an app does it for itself, or one could lead
// to such an address.
func (w Wish) withShare(cfg map[string]interface{}) {
	in := map[string]interface{}{"type": shareType, "tag": shareTag, "port": w.Share.Port}
	if !w.Share.Open {
		in["user"], in["pass"] = settings.ShareUser, w.Share.Pass
	}
	cfg["inbounds"] = append(cfg["inbounds"].([]interface{}), in)
	addresses := "ipv4_only"
	if w.IPv6 == enginecfg.IPv6Tunnel {
		addresses = "prefer_ipv4"
	}
	route := cfg["route"].(map[string]interface{})
	rules := route["rules"].([]interface{})
	for i, r := range rules {
		if isOwnAddresses(r.(map[string]interface{})) {
			route["rules"] = slices.Insert(rules, i+1,
				interface{}(map[string]interface{}{"inbound": []string{shareTag}, "action": "resolve", "strategy": addresses}),
				interface{}(map[string]interface{}{"inbound": []string{shareTag}, "ip_is_private": true, "action": "reject"}))
			return
		}
	}
}
