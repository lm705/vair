package client

import (
	"context"
	"slices"
	"sync"
	"testing"
	"testing/synctest"
	"time"
)

// Those who keep silent do not hold up the others, and neither all are asked at
// once nor more than so many wait.
func TestTheSilentMakeRoom(t *testing.T) {
	const silent, answer = 10 * time.Second, 300 * time.Millisecond
	for _, x := range []struct {
		name  string
		pace  pace
		n     int
		takes func(int) time.Duration
		most  int
		over  time.Duration
	}{
		{"all answer", pace{8, 2 * time.Second, 40}, 80, func(int) time.Duration { return answer }, 8, 3 * time.Second},
		{"none does", pace{8, 2 * time.Second, 40}, 80, func(int) time.Duration { return silent }, 40, 28 * time.Second},
		{"few are asked", pace{8, 2 * time.Second, 40}, 3, func(int) time.Duration { return silent }, 3, silent},
		{"nobody makes room", pace{some: 4}, 8, func(int) time.Duration { return silent }, 4, 20 * time.Second},
	} {
		t.Run(x.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				var mu sync.Mutex
				var now, most int
				var order []int
				began := time.Now()
				x.pace.run(t.Context(), x.n, func(i int) {
					mu.Lock()
					now++
					most = max(most, now)
					order = append(order, i)
					mu.Unlock()
					time.Sleep(x.takes(i))
					mu.Lock()
					now--
					mu.Unlock()
				})
				if took := time.Since(began); took != x.over || most != x.most {
					t.Errorf("%v, %d at a time", took, most)
				}
				slices.Sort(order)
				if len(slices.Compact(order)) != x.n {
					t.Errorf("asked %v", order)
				}
			})
		})
	}
}

// When it is stopped nobody else is asked.
func TestAPaceIsStopped(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
		defer cancel()
		var mu sync.Mutex
		asked := 0
		pace{8, 2 * time.Second, 40}.run(ctx, 100, func(int) {
			mu.Lock()
			asked++
			mu.Unlock()
			<-ctx.Done()
		})
		if asked != 16 {
			t.Errorf("asked %d", asked)
		}
	})
}
