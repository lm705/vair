package osutil

import (
	"testing"
	"time"
)

func TestAwakeWaitBeginsAgainAfterAnAbsence(t *testing.T) {
	now := 1000 * time.Hour
	w := awakeWait{limit: 20 * time.Second, left: 20 * time.Second, last: now}
	pass := func(ticks int, each time.Duration) (over bool) {
		for range ticks {
			now += each
			over = w.over(now)
		}
		return over
	}
	if pass(19, time.Second) {
		t.Fatal("over before its time")
	}
	if pass(1, 70*time.Second) {
		t.Fatal("over the moment the computer is back")
	}
	if pass(19, time.Second) {
		t.Fatal("the wait has not begun again")
	}
	if !pass(1, time.Second) {
		t.Fatal("not over after its time")
	}
}

func TestAfterAwake(t *testing.T) {
	fired := make(chan struct{}, 2)
	began := time.Now()
	a := AfterAwake(50*time.Millisecond, func() { fired <- struct{}{} })
	select {
	case <-fired:
		if took := time.Since(began); took < 40*time.Millisecond {
			t.Errorf("fired after %v", took)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("never fired")
	}
	if a.Stop() {
		t.Error("stopped after it fired")
	}
	b := AfterAwake(50*time.Millisecond, func() { fired <- struct{}{} })
	if !b.Stop() || b.Stop() {
		t.Error("Stop says the wrong thing")
	}
	select {
	case <-fired:
		t.Error("fired after Stop")
	case <-time.After(150 * time.Millisecond):
	}
}
