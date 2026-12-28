package core

import (
	"net"
	"sync/atomic"
	"time"

	"vair/internal/enginecfg"
)

// The session while it is up: whether it still stands, and its clock.

// tunWatchEvery is how often the interface is looked for. A variable so a test
// does not have to wait five seconds to see the watcher act.
var tunWatchEvery = 5 * time.Second

// watchSession follows a connection for as long as it is up, and ends it when
// what it rests on is gone.
//
// Four things are watched, and none costs traffic:
//
//   - the engines the program runs itself. One that dies — a crash, a driver
//     fault, a resume from sleep, someone killing it — leaves a listener nobody
//     serves, or a machine back on its ordinary route, under "connected". The
//     helper service reports the end of the one it runs (tunnelLost).
//
//   - the TUN interface. sing-box does not always exit when its adapter is
//     removed underneath it, so the process being alive is not proof there is
//     a tunnel. Missing twice in a row: the list the system gives can be a
//     passing blank after a sleep.
//
//   - the network card. One that starts passing other devices' traffic on turns
//     what goes around the tunnel back into it (sharing.go): the session is made
//     again for that. When the sharing ends nothing is broken, and the settings
//     come back with the next connection.
//
//   - the system's DNS servers. While IPv6 is blocked the engine may have been
//     given the address of one (enginecfg's NamedSystemDNS); another network has
//     another, and the session is made again for that too.
//
// The first two end in connectionLost, which tears the session down and puts
// the reason where the user will see it. A session ended by us is not a loss:
// its number is not the one that is up any more.
func watchSession(cm *connManager, session uint64, engines []*engineProc, iface string) {
	ours := func(cm *connManager) bool { return cm.state.Session == session }
	for _, e := range engines {
		go func() {
			<-e.gone
			if sessionStillOurs(cm, session) {
				vlog("error", "%s ended on its own: %v", e.name, e.died())
				connectionLost(errEngineStopped.Error(), ours)
			}
		}()
	}
	go func() {
		tick := time.NewTicker(tunWatchEvery)
		defer tick.Stop()
		cm.mu.Lock()
		shared := cm.startedWith != nil && cm.startedWith.Shared
		cm.mu.Unlock()
		asked, _ := namedSystemDNS()
		for missing, sharing, moved := 0, 0, 0; ; {
			<-tick.C
			if !sessionStillOurs(cm, session) {
				return
			}
			if now, known := namedSystemDNS(); !known || now == asked {
				moved = 0
			} else if moved++; moved == 2 {
				go reconnectLive(cm.snap(), "the network has other DNS servers")
			}
			if iface == "" {
				continue
			}
			if forwards, _ := uplinkForwards(); !forwards || shared {
				sharing = 0
			} else if sharing++; sharing == 2 {
				go reconnectLive(cm.snap(), "this computer has started to share its connection")
			}
			if _, err := net.InterfaceByName(iface); err == nil {
				missing = 0
				continue
			}
			if missing++; missing == 2 {
				connectionLost("the tunnel interface is gone", ours)
				return
			}
		}
	}()
}

// namedSystemDNS is the system's resolver an engine started now would be given,
// "" when it would find them itself; known is false while there is no network to
// tell.
func namedSystemDNS() (addr string, known bool) {
	s := enginecfg.Session{Options: enginecfg.Options{IPv6: ipv6Mode()}, SystemDNS: systemDNSAddrs()}
	return s.NamedSystemDNS(), len(s.SystemDNS) > 0
}

// lastSession numbers the sessions (connManager.goesUp).
var lastSession atomic.Uint64

// sessionStillOurs reports whether the session known by that number is the one
// that is up now.
func sessionStillOurs(cm *connManager, session uint64) bool {
	cm.mu.Lock()
	defer cm.mu.Unlock()
	return cm.state.Status == ConnConnected && cm.state.Session == session
}

func startUptimeTicker(cm *connManager, session uint64) {
	go func() {
		t := time.NewTicker(5 * time.Second)
		defer t.Stop()
		for range t.C {
			if !sessionStillOurs(cm, session) {
				return
			}
			state.broadcast(SSEEvent{Type: "conn_update", Payload: cm.snap()})
		}
	}()
}
