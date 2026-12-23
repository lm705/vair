package core

import (
	"net"
	"os/exec"
	"time"
)

// The session while it is up: whether it still stands, and its clock.

// tunWatchEvery is how often the interface is looked for. A variable so a test
// does not have to wait five seconds to see the watcher act.
var tunWatchEvery = 5 * time.Second

// watchSession follows a connection for as long as it is up, and ends it when
// what it rests on is gone.
//
// Two things are watched, and neither costs traffic:
//
//   - the engine process. exitCh used to be read only during the startup
//     window, so an engine that died later — a crash, a driver fault, a
//     resume from sleep, someone killing it — left "connected" on screen with
//     the machine back on its ordinary route and the user's own address
//     showing. This is the same channel, read for the whole session.
//   - the TUN interface. sing-box does not always exit when its adapter is
//     removed underneath it, so the process being alive is not proof there is
//     a tunnel. net.InterfaceByName is a syscall against a list the kernel
//     already has; every few seconds is nothing.
//
// Both end in connectionLost, which tears the session down and puts the reason
// where the user will see it, rather than leaving a window that says connected.
//
// The session is identified by cmd: stopConnectionLocked clears cm.cmd, so a
// teardown we performed ourselves is seen here as "not ours any more" and the
// watcher retires quietly instead of reporting a loss.
func watchSession(cm *connManager, cmd *exec.Cmd, exitCh <-chan error, iface string) {
	if exitCh == nil && iface == "" {
		return // nothing to follow (a split chain: its halves are tracked apart)
	}
	ours := func(cm *connManager) bool { return cm.cmd == cmd }
	go func() {
		tick := time.NewTicker(tunWatchEvery)
		defer tick.Stop()
		for {
			select {
			case <-exitCh:
				if !sessionStillOurs(cm, cmd) {
					return // we killed it: an ordinary disconnect or switch
				}
				connectionLost("the engine stopped", ours)
				return
			case <-tick.C:
				if !sessionStillOurs(cm, cmd) {
					return
				}
				if iface == "" {
					continue
				}
				if _, err := net.InterfaceByName(iface); err != nil {
					connectionLost("the tunnel interface is gone", ours)
					return
				}
			}
		}
	}()
}

// sessionStillOurs reports whether the connection the watcher was started for
// is the one that is up now.
func sessionStillOurs(cm *connManager, cmd *exec.Cmd) bool {
	cm.mu.Lock()
	defer cm.mu.Unlock()
	return cm.state.Status == ConnConnected && cm.cmd == cmd
}

func startUptimeTicker(cm *connManager) {
	go func() {
		t := time.NewTicker(5 * time.Second)
		defer t.Stop()
		for range t.C {
			cm.mu.Lock()
			ok := cm.state.Status == ConnConnected
			cm.mu.Unlock()
			if !ok {
				return
			}
			state.broadcast(SSEEvent{Type: "conn_update", Payload: cm.snap()})
		}
	}()
}
