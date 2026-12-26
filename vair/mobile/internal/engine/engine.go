// Package engine runs xray and sing-box in one process, for one server.
package engine

import (
	"context"
	"fmt"
	"net"
	"os"

	"vair/internal/link"
	"vair/mobile/internal/check"
	"vair/mobile/internal/keeper"
	"vair/mobile/internal/phone"

	box "github.com/sagernet/sing-box"
	"github.com/sagernet/sing-box/adapter"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/include"
	"github.com/sagernet/sing-box/option"
	singjson "github.com/sagernet/sing/common/json"
	M "github.com/sagernet/sing/common/metadata"
	"github.com/sagernet/sing/service"

	"github.com/xtls/xray-core/core"
)

// Version names the engines.
func Version() string { return "xray " + core.Version() + ", sing-box " + C.Version }

// Running is a connection that is up.
type Running struct {
	box  *box.Box
	xray *xrayCore // nil when sing-box speaks the server's protocol
	stop context.CancelFunc

	pulse *keeper.Pulse
	table *table
}

// serverTag is what the server is called in sing-box's configuration.
const serverTag = "proxy"

// Start starts the engines for a server whose address is known. The names are the
// ones the apps were told on this tunnel before.
func Start(p *phone.Phone, n *link.Node, w Wish, names *Names) (*Running, error) {
	boxConfig, xrayConfig, err := configs(n, w, p.HasIPv6())
	if err != nil {
		return nil, err
	}
	tun := w.Tunnel()
	return startWith(p, boxConfig, xrayConfig, &tun, names, reasons(boxConfig, w.Settings)...)
}

// startWith starts the engines with these configurations, on the tunnel there is.
// Without one it is a test, and its lines do not go to the app's log. The reasons
// are of sing-box's routing rules, in their order.
func startWith(p *phone.Phone, boxConfig, xrayConfig []byte, tun *phone.Tun, names *Names, reasons ...string) (r *Running, err error) {
	current.Store(p)
	ctx, cancel := context.WithCancel(service.ContextWithDefaultRegistry(context.Background()))
	r = &Running{stop: cancel, pulse: keeper.NewPulse(), table: &table{phone: p, reasons: map[adapter.Rule]string{}, all: map[int64]*entry{}}}
	defer func() {
		if err != nil {
			r.Close()
			r = nil
		}
	}()
	if xrayConfig != nil {
		if r.xray, err = startXray(xrayConfig); err != nil {
			return r, err
		}
		ctx = service.ContextWithPtr(ctx, r.xray)
	}
	ctx = service.ContextWithPtr(ctx, p)
	ctx = service.ContextWith[adapter.PlatformInterface](ctx, &platform{phone: p, tun: tun})
	inbounds, outbounds, resolvers := include.InboundRegistry(), include.OutboundRegistry(), include.DNSTransportRegistry()
	registerShare(inbounds)
	registerXray(outbounds)
	registerLocalDNS(resolvers)
	ctx = box.Context(ctx, inbounds, outbounds, include.EndpointRegistry(), resolvers,
		include.ServiceRegistry(), include.CertificateProviderRegistry())

	options, err := caught(func() (option.Options, error) {
		return singjson.UnmarshalExtendedContext[option.Options](ctx, boxConfig)
	})
	if err != nil {
		return r, fmt.Errorf("sing-box: %w", err)
	}
	if names != nil {
		if options.DNS != nil {
			names.use(options.DNS.Servers)
		}
		ctx = service.ContextWith[adapter.CacheFile](ctx, names)
	}
	// Its lines go to the app (boxLog) and nowhere else: what a library prints
	// ends up in Android's system log.
	if options.Log == nil {
		options.Log = &option.LogOptions{}
	}
	options.Log.Output = os.DevNull
	if r.box, err = caught(func() (*box.Box, error) { return box.New(box.Options{Context: ctx, Options: options}) }); err != nil {
		return r, fmt.Errorf("sing-box: %w", err)
	}
	// Not PlatformLogWriter: with that sing-box keeps a cache file on the disk.
	if tun != nil {
		r.box.LogFactory().AttachPlatformWriter(boxLog{p})
	}
	r.box.Router().AppendTracker(tracker{r.pulse, r.table, r.box.Router()})
	for i, rule := range r.box.Router().Rules() {
		if i < len(reasons) {
			r.table.reasons[rule] = reasons[i]
		}
	}
	if _, err = caught(func() (struct{}, error) { return struct{}{}, r.box.Start() }); err != nil {
		return r, fmt.Errorf("sing-box: %w", err)
	}
	return r, nil
}

// caught is what f gives. An engine panics over some configurations, and a server
// comes from somebody else's list: that is a reason not to use it, and not the end
// of the app.
func caught[T any](f func() (T, error)) (v T, err error) {
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("the engine cannot read the configuration: %v", r)
		}
	}()
	return f()
}

func (r *Running) Close() {
	if r.box != nil {
		_ = r.box.Close()
	}
	if r.xray != nil {
		r.xray.close()
	}
	r.stop()
}

func (r *Running) Traffic() *keeper.Pulse { return r.pulse }

// Renew has sing-box's part done already: it watches the network itself, and
// drops its connections. xray does not notice, so it starts afresh.
func (r *Running) Renew() error {
	if r.xray == nil {
		return nil
	}
	return r.xray.restart()
}

// This much sent over TCP during a question says that somebody takes it. A long
// upload brings nothing back, and can hold a question up for longer than it may
// take. Without a server only the buffers fill.
const stillPushing = 128 << 10

// Ask fetches a page through the server and returns the round trip, in
// milliseconds.
func (r *Running) Ask(ctx context.Context) (int64, error) {
	heard, pushed := r.pulse.Heard.Load(), r.pulse.Pushed.Load()
	ms, err := check.Delay(ctx, r.Dial)
	// The apps may have had better luck than the question.
	if err != nil && (r.pulse.Heard.Load() > heard || r.pulse.Pushed.Load() > pushed+stillPushing) {
		return 0, nil
	}
	return ms, err
}

// Dial opens a connection the way the tunnel's traffic goes.
func (r *Running) Dial(ctx context.Context, network, addr string) (net.Conn, error) {
	if out, ok := r.box.Outbound().Outbound(serverTag); ok {
		return out.DialContext(ctx, network, M.ParseSocksaddr(addr))
	}
	if ep, ok := r.box.Endpoint().Get(serverTag); ok {
		return ep.DialContext(ctx, network, M.ParseSocksaddr(addr))
	}
	return nil, fmt.Errorf("no way to the server")
}
