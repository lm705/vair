package engine

import (
	"net/netip"
	"sync"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/dns/transport/fakeip"
	"github.com/sagernet/sing-box/option"
)

// Names remembers which site each placeholder address stands for.
//
// The tunnel answers the apps' questions with placeholders (FakeIP), and an app
// keeps the answer: a browser for a minute, whatever it is told. The tunnel stays
// when the server is changed or connected to again, so the apps notice nothing and
// go on with the addresses they have. An engine that began its table afresh would
// not know them, and would soon give them to other sites. So the table is the
// connection's, and each engine goes on with it.
//
// It is a list of the sites visited, and is never written to the disk.
type Names struct {
	restOfCacheFile
	*fakeip.MemoryStorage

	mu   sync.Mutex
	v4   netip.Prefix                // of the engine there is, as v6 is; not valid without
	v6   netip.Prefix                // IPv6 through the VPN
	last map[netip.Prefix]netip.Addr // which address of a range was given out last
}

// restOfCacheFile is nil. sing-box keeps such a table in its cache file, along with
// things that nothing in our configurations asks for.
type restOfCacheFile struct{ adapter.CacheFile }

var _ adapter.CacheFile = (*Names)(nil)

func NewNames() *Names {
	return &Names{MemoryStorage: fakeip.NewMemoryStorage(), last: map[netip.Prefix]netip.Addr{}}
}

// use tells the ranges the next engine takes its placeholders from. sing-box begins
// afresh when they are others than before, and they are when the user changes what
// becomes of IPv6.
func (n *Names) use(servers []option.DNSServerOptions) {
	n.mu.Lock()
	defer n.mu.Unlock()
	for _, s := range servers {
		if o, ok := s.Options.(*option.FakeIPDNSServerOptions); ok {
			n.v4, n.v6 = o.Inet4Range.Build(netip.Prefix{}), o.Inet6Range.Build(netip.Prefix{})
		}
	}
}

// Forget drops the names. The addresses go on from where they were, so that one an
// app still has does not lead to another site.
func (n *Names) Forget() { _ = n.MemoryStorage.FakeIPReset() }

func (n *Names) FakeIPMetadata() *adapter.FakeIPMetadata {
	n.mu.Lock()
	defer n.mu.Unlock()
	last := func(of netip.Prefix) netip.Addr {
		if a, ok := n.last[of]; ok || !of.IsValid() {
			return a
		}
		return of.Addr().Next() // where sing-box begins
	}
	return &adapter.FakeIPMetadata{Inet4Range: n.v4, Inet6Range: n.v6, Inet4Current: last(n.v4), Inet6Current: last(n.v6)}
}

func (n *Names) FakeIPSaveMetadata(m *adapter.FakeIPMetadata) error {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.last[m.Inet4Range], n.last[m.Inet6Range] = m.Inet4Current, m.Inet6Current
	return nil
}

func (n *Names) StoreFakeIP() bool { return true }
func (n *Names) StoreRDRC() bool   { return false }
func (n *Names) StoreDNS() bool    { return false }
func (n *Names) LoadMode() string  { return "" }
