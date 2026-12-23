package main

import (
	"context"
	"errors"
	"net"
	"time"

	"vair/helper/api"
	"vair/internal/netprobe"
)

// lookupWait is what a lookup gets: the app gives up on one after as long.
const lookupWait = 2500 * time.Millisecond

var (
	lookupClient = netprobe.NewDoHClient()
	// Variables only for tests.
	lookupURL  = netprobe.DoHURL
	lookupPort = "53"
)

// lookup answers api.OpLookup. The question goes out as the engine's traffic
// does, past the block by the service's control group.
func (srv *server) lookup(req *api.Request) *api.Response {
	ips, err := srv.ask(req)
	resp := &api.Response{ID: req.ID, OK: true}
	switch {
	case netprobe.NoSuchHost(err):
		resp.NoSuchHost = true
	case err != nil:
		return &api.Response{ID: req.ID, Error: err.Error()}
	}
	for _, ip := range ips {
		resp.Addresses = append(resp.Addresses, ip.String())
	}
	return resp
}

func (srv *server) ask(req *api.Request) ([]net.IP, error) {
	if srv.tunnel.running() {
		return nil, errors.New("a tunnel is up: names are asked for through it")
	}
	if len(req.ServerIPs) != 1 || net.ParseIP(req.ServerIPs[0]) == nil {
		return nil, errors.New("a lookup names one DNS server, by its address")
	}
	if len(req.Name) > 253 {
		return nil, errors.New("not a DNS name")
	}
	if _, err := netprobe.Query(req.Name, netprobe.TypeA); err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), lookupWait)
	defer cancel()
	if req.PlainDNS {
		return netprobe.LookupIP(ctx, netprobe.PlainResolver(net.JoinHostPort(req.ServerIPs[0], lookupPort)), req.Name)
	}
	return netprobe.LookupDoH(ctx, lookupClient, lookupURL(req.ServerIPs[0]), req.Name)
}
