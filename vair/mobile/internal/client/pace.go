package client

import (
	"context"
	"sync"
	"time"
)

// pace is how many servers are asked at a time. Those that answer are few, so that
// they do not spoil each other's numbers; the ones that keep silent do nothing but
// wait, and there may be more of them.
type pace struct {
	some int           // at once
	late time.Duration // who takes longer makes room for the next one; 0 is nobody
	most int           // with those that are late
}

// run calls f with the numbers up to n, in their order, until ctx ends.
func (p pace) run(ctx context.Context, n int, f func(int)) {
	asked := make(chan struct{}, p.some)
	all := make(chan struct{}, max(p.some, p.most))
	take := func(place chan struct{}) bool {
		select {
		case place <- struct{}{}:
			return ctx.Err() == nil
		case <-ctx.Done():
			return false
		}
	}
	var running sync.WaitGroup
	for i := range n {
		if !take(all) || !take(asked) {
			break
		}
		running.Go(func() {
			room := sync.OnceFunc(func() { <-asked })
			if p.late > 0 {
				defer time.AfterFunc(p.late, room).Stop()
			}
			f(i)
			room()
			<-all
		})
	}
	running.Wait()
}
