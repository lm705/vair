package main

import (
	"sync"
	"time"

	"vair/helper/api"
)

// turns keeps what changes the machine to one at a time: one start, stop or
// block of the tunnel, one start or stop of the DPI engine, one set of firewall
// rules.
//
// Every connection is served by a goroutine of its own, and the app keeps more
// than one. Two starts at once both found no engine running, and what one put
// up the other took down; so did a start and the teardown of a connection that
// had just closed, or of an engine that had just died.
//
// What only reads, and the ping that renews a lease, waits for nobody: a start
// takes seconds, and an unanswered ping ends a tunnel.
type turns struct {
	tunnel   sync.Mutex
	dpi      sync.Mutex
	firewall sync.Mutex
}

// of is the turn a request waits for, nil when it waits for none.
func (t *turns) of(op api.Op) *sync.Mutex {
	switch op {
	case api.OpStartTUN, api.OpStop, api.OpKillSwitch, api.OpSessionBlock, api.OpPersistentBlock:
		return &t.tunnel
	case api.OpPutDPIBundle, api.OpDPIStart, api.OpDPIStop, api.OpDPIVPNTargets:
		return &t.dpi
	case api.OpFirewall:
		return &t.firewall
	}
	return nil
}

// close takes the turns for good, for the teardown the process ends with: no
// request starts anything after it. One still running gets limit to finish —
// the system does not wait for ever, and the teardown matters more.
func (t *turns) close(limit time.Duration) {
	deadline := time.Now().Add(limit)
	for _, mu := range []*sync.Mutex{&t.tunnel, &t.dpi} {
		for !mu.TryLock() && time.Now().Before(deadline) {
			time.Sleep(20 * time.Millisecond)
		}
	}
}

// closeWait is the limit both services give it.
const closeWait = 5 * time.Second
