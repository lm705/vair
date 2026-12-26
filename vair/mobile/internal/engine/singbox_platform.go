package engine

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"

	"vair/mobile/internal/phone"

	"github.com/sagernet/sing-box/adapter"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/option"
	tun "github.com/sagernet/sing-tun"
	"github.com/sagernet/sing/common/control"
	"github.com/sagernet/sing/common/logger"
	"github.com/sagernet/sing/common/x/list"
)

// platform is the phone as sing-box asks for it (adapter.PlatformInterface).
// The questions with no answer here are at the end.
type platform struct {
	phone *phone.Phone
	tun   *phone.Tun // the one that holds the traffic already
	net   adapter.NetworkManager
	addr  []netip.Addr
}

var _ adapter.PlatformInterface = (*platform)(nil)

func (p *platform) Initialize(m adapter.NetworkManager) error { p.net = m; return nil }

func (p *platform) UsePlatformAutoDetectInterfaceControl() bool { return true }
func (p *platform) AutoDetectInterfaceControl(fd int) error {
	return p.phone.Protect(fd)
}

func (p *platform) UsePlatformInterface() bool { return true }

// OpenInterface has the app put the tunnel up, and gives sing-box a descriptor
// of its own: the app's stays open when sing-box closes this one.
func (p *platform) OpenInterface(o *tun.Options, _ option.TunPlatformOptions) (tun.Tun, error) {
	addresses := append(slices.Clone(o.Inet4Address), o.Inet6Address...)
	servers, err := o.DNSServerAddress()
	if err != nil {
		return nil, err
	}
	// Another tunnel than the one there is would let the traffic by for a moment,
	// or what this one is to refuse for good.
	if p.tun == nil || int(o.MTU) != p.tun.MTU || !slices.Equal(addresses, p.tun.Addresses) || !slices.Equal(servers, p.tun.DNS) {
		return nil, errors.New("the engine asks for another tunnel than the phone has")
	}
	fd, err := p.phone.OpenTun(*p.tun)
	if err != nil {
		return nil, err
	}
	if o.Name, o.FileDescriptor, err = takeTun(int(fd)); err != nil {
		return nil, fmt.Errorf("the tunnel's descriptor: %w", err)
	}
	o.InterfaceMonitor.RegisterMyInterface(o.Name)
	for _, a := range addresses {
		p.addr = append(p.addr, a.Addr())
	}
	t, err := tun.New(*o)
	if err != nil {
		closeTun(o.FileDescriptor)
	}
	return t, err
}

func (p *platform) ProcessPlatformOptions(option.TunPlatformOptions) error { return nil }
func (p *platform) MyInterfaceAddress() []netip.Addr                       { return p.addr }

func (p *platform) UsePlatformNetworkInterfaces() bool { return true }
func (p *platform) NetworkInterfaces() ([]adapter.NetworkInterface, error) {
	return interfaces(p.phone)
}

func (p *platform) UsePlatformDefaultInterfaceMonitor() bool { return true }
func (p *platform) CreateDefaultInterfaceMonitor(l logger.Logger) tun.DefaultInterfaceMonitor {
	return &monitor{platform: p, log: l}
}

// interfaces are the networks as sing-box takes them.
func interfaces(p *phone.Phone) ([]adapter.NetworkInterface, error) {
	nets, err := p.Networks()
	if err != nil {
		return nil, err
	}
	types := map[string]C.InterfaceType{
		"wifi": C.InterfaceTypeWIFI, "cellular": C.InterfaceTypeCellular, "ethernet": C.InterfaceTypeEthernet,
	}
	var out []adapter.NetworkInterface
	for _, n := range nets {
		i := adapter.NetworkInterface{
			Interface:  control.Interface{Index: n.Index, MTU: n.MTU, Name: n.Name, Flags: net.FlagUp | net.FlagRunning},
			Type:       C.InterfaceTypeOther,
			DNSServers: n.DNS,
			Expensive:  n.Metered,
		}
		if t, ok := types[n.Type]; ok {
			i.Type = t
		}
		for _, a := range n.Addresses {
			if prefix, err := netip.ParsePrefix(a); err == nil {
				i.Addresses = append(i.Addresses, prefix)
			}
		}
		for _, g := range n.Gateways {
			g, _, _ = strings.Cut(g, "%")
			if a, err := netip.ParseAddr(g); err == nil {
				i.Gateways = append(i.Gateways, a)
			}
		}
		out = append(out, i)
	}
	return out, nil
}

// monitor tells sing-box which network the phone is on.
type monitor struct {
	platform *platform
	log      logger.Logger

	turn sync.Mutex // of update: the older of two must not be the one that stays

	mu        sync.Mutex
	now       *control.Interface
	id        int64 // the network's own number
	callbacks list.List[tun.DefaultInterfaceUpdateCallback]
	mine      []string
	stop      func()
}

func (m *monitor) Start() error {
	m.stop = m.platform.phone.Watch(m.update)
	m.update()
	if m.DefaultInterface() == nil {
		return errors.New("the phone has no network")
	}
	return nil
}

func (m *monitor) Close() error {
	if m.stop != nil {
		m.stop()
	}
	return nil
}

func (m *monitor) update() {
	m.turn.Lock()
	defer m.turn.Unlock()
	if err := m.platform.net.UpdateInterfaces(); err != nil {
		m.log.Error("the phone's networks: ", err)
	}
	var now *control.Interface
	n := m.platform.phone.Network()
	if n.Index >= 0 {
		var err error
		if now, err = m.platform.net.InterfaceFinder().ByIndex(n.Index); err != nil {
			m.log.Error("the phone's network: ", err)
		}
	}
	m.mu.Lock()
	same := m.id == n.ID && (m.now == nil) == (now == nil)
	m.now, m.id = now, n.ID
	calls := m.callbacks.Array()
	m.mu.Unlock()
	if same {
		return
	}
	for _, f := range calls {
		f(now, 0)
	}
}

func (m *monitor) DefaultInterface() *control.Interface {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.now
}

func (m *monitor) RegisterCallback(f tun.DefaultInterfaceUpdateCallback) *list.Element[tun.DefaultInterfaceUpdateCallback] {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.callbacks.PushBack(f)
}

func (m *monitor) UnregisterCallback(e *list.Element[tun.DefaultInterfaceUpdateCallback]) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.callbacks.Remove(e)
}

func (m *monitor) RegisterMyInterface(name string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.mine = append(m.mine, name)
}

func (m *monitor) MyInterfaces() []string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.mine
}

func (*monitor) OverrideAndroidVPN() bool { return false }
func (*monitor) AndroidVPNEnabled() bool  { return false }

// ─────────────────────── not asked of a phone ───────────────────────

var errNotHere = errors.New("not on a phone")

func (*platform) UnderNetworkExtension() bool              { return false }
func (*platform) UnderAppStore() bool                      { return false }
func (*platform) NetworkExtensionIncludeAllNetworks() bool { return false }
func (*platform) ClearDNSCache()                           {}
func (*platform) RequestPermissionForWIFIState() error     { return nil }
func (*platform) ReadWIFIState(context.Context) adapter.WIFIState {
	return adapter.WIFIState{}
}
func (*platform) UsePlatformWIFIMonitor() bool           { return true }
func (*platform) UsePlatformConnectionOwnerFinder() bool { return true }
func (*platform) FindConnectionOwner(*adapter.FindConnectionOwnerRequest) (*adapter.ConnectionOwner, error) {
	return nil, errNotHere
}
func (*platform) UsePlatformNotification() bool                             { return true }
func (*platform) SendNotification(*adapter.Notification) error              { return nil }
func (*platform) CancelNotification(string, int32) error                    { return nil }
func (*platform) UsePlatformNeighborResolver() bool                         { return true }
func (*platform) StartNeighborMonitor(adapter.NeighborUpdateListener) error { return nil }
func (*platform) CloseNeighborMonitor(adapter.NeighborUpdateListener) error { return nil }
func (*platform) UsePlatformShell() bool                                    { return false }
func (*platform) CheckPlatformShell() error                                 { return errNotHere }
func (*platform) OpenShellSession(*adapter.PlatformUser, string, []string, string, int32, int32) (adapter.ShellSession, error) {
	return nil, errNotHere
}
func (*platform) LookupUser(string) (*adapter.PlatformUser, error) { return nil, errNotHere }
func (*platform) LookupSFTPServer() (string, error)                { return "", errNotHere }
func (*platform) ReadSystemSSHHostKey() ([]byte, error)            { return nil, errNotHere }
func (*platform) TailscaleHostname() string                        { return "" }
func (*platform) UsePlatformBridge() bool                          { return false }
func (*platform) CreateBridge(adapter.BridgeOptions) (adapter.BridgeSession, error) {
	return nil, errNotHere
}
