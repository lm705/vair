package main

import (
	"testing"
	"time"

	"vair/helper/api"
)

// The lease watcher ticks every second; a tick that comes much later means the
// helper itself was not running, and the app could not have pinged either.
func TestAwayClock(t *testing.T) {
	t0 := time.Unix(1_000_000, 0)
	c := awayClock{last: t0}
	steps := []struct {
		after time.Duration
		away  bool
	}{
		{time.Second, false},
		{1500 * time.Millisecond, false}, // a slow tick is not a machine away
		{leaseAwayGap, false},
		{25 * time.Second, true}, // the VM held still by its host
		{time.Second, false},     // and back to normal at once
	}
	now := t0
	for i, s := range steps {
		now = now.Add(s.after)
		gap, away := c.away(now)
		if gap != s.after || away != s.away {
			t.Errorf("step %d: away(%v later) = %v, %v; want %v, %v", i, s.after, gap, away, s.after, s.away)
		}
	}
}

// After the machine was away the app has two pings' worth of lease: more than
// one ping interval, so the first ping after waking is in time, and less than a
// full lease, so a client that really stopped is not kept for longer than it
// would have been.
func TestLeaseAfterAway(t *testing.T) {
	ping := time.Duration(api.PingIntervalSec) * time.Second
	if leaseAfterAway <= ping {
		t.Fatalf("leaseAfterAway %v must outlast a ping interval (%v)", leaseAfterAway, ping)
	}
	if leaseAfterAway > leaseDuration(0) {
		t.Fatalf("leaseAfterAway %v must not exceed the default lease (%v)", leaseAfterAway, leaseDuration(0))
	}
}
