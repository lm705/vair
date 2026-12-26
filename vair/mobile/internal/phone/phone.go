// Package phone is the phone as the rest of the library sees it: the app that
// puts the tunnel up and lets sockets past it, and the networks under it.
package phone

import (
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"vair/mobile/internal/settings"
)

// App is what is asked of the app (libvair.Platform, where it is explained).
type App interface {
	Protect(fd int32) bool
	OpenTun(spec string) (int32, error)
	Networks() (string, error)
	LocalAddresses() (string, error)
	Owner(network, from, to string) int32
	Log(level, line string)
}

// Tun is a tunnel the app is asked to put up.
type Tun struct {
	MTU       int            `json:"mtu"`
	Addresses []netip.Prefix `json:"addresses"`
	Routes    []netip.Prefix `json:"routes"`
	DNS       []netip.Addr   `json:"dns"`
	Apps      []string       `json:"apps"`     // packages it does not take the traffic of
	Only      []string       `json:"only"`     // the only packages it takes the traffic of, none for all
	PastIPv6  bool           `json:"pastIpv6"` // IPv6 goes around it, and is not refused
}

// Phone is the app, and the network the phone is on.
type Phone struct {
	app   App
	names atomic.Pointer[string] // who is asked for names (AskNamesOf)

	mu       sync.Mutex
	net      Network
	watchers map[int]func()
	numbered int
}

// Network is the network the phone is on.
type Network struct {
	ID    int64  // another one for another Wi-Fi
	Name  string // of its interface
	Index int    // of its interface; -1 is no network
}

func New(app App) *Phone {
	p := &Phone{app: app, net: Network{Index: -1}, watchers: map[int]func(){}}
	p.AskNamesOf(settings.Settings{}.Full().DirectDNS)
	return p
}

// Online says whether the phone has a network.
func (p *Phone) Online() bool { return p.Network().Index >= 0 }

// Log writes a line to the app's log.
func (p *Phone) Log(level, format string, args ...interface{}) {
	p.app.Log(level, fmt.Sprintf(format, args...))
}

var ErrUnprotected = errors.New("the system did not let the connection past the tunnel")

// Protect keeps a socket out of the tunnel, or fails its connection: one that is
// not kept out would go round and round in it.
func (p *Phone) Protect(fd int) error {
	if !p.app.Protect(int32(fd)) {
		return ErrUnprotected
	}
	return nil
}

// Control is Protect for a net.Dialer.
func (p *Phone) Control(_, _ string, c syscall.RawConn) error {
	var refused error
	if err := c.Control(func(fd uintptr) { refused = p.Protect(int(fd)) }); err != nil {
		return err
	}
	return refused
}

// Dialer connects around the tunnel.
func (p *Phone) Dialer() *net.Dialer {
	return &net.Dialer{Timeout: 5 * time.Second, Control: p.Control}
}

// SetNetwork notes the network the phone is on, and says whether it is another
// one than before.
func (p *Phone) SetNetwork(n Network) bool {
	p.mu.Lock()
	changed := p.net != n
	p.net = n
	calls := slices.Collect(maps.Values(p.watchers))
	p.mu.Unlock()
	for _, f := range calls {
		f()
	}
	return changed
}

func (p *Phone) Network() Network {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.net
}

// OpenTun puts a tunnel up, or leaves it up, and returns its descriptor, which
// stays the app's.
func (p *Phone) OpenTun(spec Tun) (int32, error) {
	text, err := json.Marshal(spec)
	if err != nil {
		return 0, err
	}
	return p.app.OpenTun(string(text))
}

// Watch has f called when the network under the tunnel may have changed, until
// the watcher says stop. Several engines run at once while servers are tested.
func (p *Phone) Watch(f func()) (stop func()) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.numbered++
	id := p.numbered
	p.watchers[id] = f
	return func() {
		p.mu.Lock()
		defer p.mu.Unlock()
		delete(p.watchers, id)
	}
}
