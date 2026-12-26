package engine

import (
	"context"
	"net"

	"vair/mobile/internal/phone"

	"github.com/sagernet/sing-box/adapter"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/dns"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/service"

	mDNS "github.com/miekg/dns"
)

// localDNS is sing-box's "local" server on a phone. Its own one reads the
// system's resolvers from files Android does not have; this one asks the
// resolvers of the network the phone is on, around the tunnel. It gets only the
// names of the local network.
type localDNS struct {
	dns.TransportAdapter
	phone *phone.Phone
}

func registerLocalDNS(r *dns.TransportRegistry) {
	dns.RegisterTransport[option.LocalDNSServerOptions](r, C.DNSTypeLocal, func(ctx context.Context, _ log.ContextLogger, tag string, o option.LocalDNSServerOptions) (adapter.DNSTransport, error) {
		p := service.PtrFromContext[phone.Phone](ctx)
		if p == nil {
			return nil, E.New("no phone to ask for its resolvers")
		}
		return &localDNS{dns.NewTransportAdapterWithLocalOptions(C.DNSTypeLocal, tag, o), p}, nil
	})
}

func (*localDNS) Start(adapter.StartStage, *adapter.Scope) error { return nil }
func (*localDNS) Reset()                                         {}

func (l *localDNS) Exchange(ctx context.Context, m *mDNS.Msg) (*mDNS.Msg, error) {
	err := E.New("the network has no DNS server")
	for _, server := range l.phone.DNS() {
		var answer *mDNS.Msg
		for _, network := range []string{"udp", "tcp"} {
			c := &mDNS.Client{Net: network, Dialer: l.phone.Dialer()}
			answer, _, err = c.ExchangeContext(ctx, m, net.JoinHostPort(server, "53"))
			if err != nil || !answer.Truncated {
				break
			}
		}
		if err == nil {
			return answer, nil
		}
	}
	return nil, err
}

func (l *localDNS) ExchangeAsync(ctx context.Context, m *mDNS.Msg, done func(*mDNS.Msg, error)) {
	go func() { done(l.Exchange(ctx, m)) }()
}
