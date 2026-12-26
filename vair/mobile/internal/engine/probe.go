package engine

import (
	"context"
	"net"
	"sync/atomic"

	"vair/internal/link"
	"vair/mobile/internal/fetch"
	"vair/mobile/internal/phone"

	M "github.com/sagernet/sing/common/metadata"
	xnet "github.com/xtls/xray-core/common/net"
)

// probes is how many tests are running.
var probes atomic.Int64

// Probe starts an engine for a server whose address is known, for it alone and
// beside the connection there may be, has f ask what it wants to know through it,
// and stops it. The way to the server is around the tunnel, as a connection's is.
func Probe(p *phone.Phone, n *link.Node, w Wish, f func(through fetch.Dial) error) error {
	config, xray, err := probeConfig(n, w)
	if err != nil {
		return err
	}
	probes.Add(1)
	defer probes.Add(-1)
	if !xray {
		r, err := startWith(p, config, nil, nil, nil)
		if err != nil {
			return err
		}
		defer r.Close()
		return f(r.Dial)
	}
	current.Store(p)
	x, err := startXray(config)
	if err != nil {
		return err
	}
	defer x.close()
	return f(func(ctx context.Context, _, addr string) (net.Conn, error) {
		return x.dialTCP(ctx, xrayDest(xnet.Network_TCP, M.ParseSocksaddr(addr)))
	})
}
