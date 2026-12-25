package wfp

import (
	"errors"
	"slices"
	"sync"
)

// The DPI bypass's re-sent packets.
//
// winws2 takes the packets it may change from the network stack with WinDivert
// and hands them back — changed, or as they were. Windows classifies a packet
// handed back that way at the connect layer once more, and by then the program
// that sent it is gone from it: the classification is the System process's. So
// a block let a program's connection out — its program is allowed — and then
// stopped the connection's first packet. Found in the test VM: the proxy
// kill-switch up, the bypass running, every connection xray made directly
// stuck in SYN-SENT, and the Security log showing each SYN dropped by "block
// everything else" as System's (pid 4).
//
// So while the bypass runs every block lets System out on the ports the bypass
// captures, and on no other. What a program sends is decided at its own
// connect first: a browser outside the proxy is stopped there, and its packets
// never reach the bypass — only the allowed programs' packets come back as
// System's. What else passes is the kernel's own traffic to those ports, which
// is rare; its usual kind, SMB, is on 445 and stays blocked.
//
// The blocks are this process's (OpenSession, InstallPersistent) and so is the
// bypass — the helper service runs both, and so does the portable app — so a
// change here re-applies every block standing.

// PortRange is a range of ports, both ends included.
type PortRange struct{ Lo, Hi uint16 }

// Bypass is what the DPI bypass captures: the remote ports, by protocol. The
// zero value is no bypass running.
type Bypass struct {
	TCP, UDP []PortRange
}

func (b Bypass) equal(o Bypass) bool {
	return slices.Equal(b.TCP, o.TCP) && slices.Equal(b.UDP, o.UDP)
}

// each gives the filter for each protocol's re-sent packets: System's, on the
// ports the bypass captures.
func (b Bypass) each(add func(name string, conds []wfpCond)) {
	for _, p := range []struct {
		proto uint8
		name  string
		ports []PortRange
	}{{6, "TCP", b.TCP}, {17, "UDP", b.UDP}} {
		if len(p.ports) == 0 {
			continue
		}
		conds := []wfpCond{condApp(systemApp), condProtocol(p.proto)}
		for _, r := range p.ports {
			conds = append(conds, condRemotePortRange(r.Lo, r.Hi))
		}
		add("the DPI bypass's re-sent packets, "+p.name, conds)
	}
}

// liveSession is one OpenSession or OpenStanding block, as the registry
// re-applies it.
type liveSession struct {
	o     BlockOptions
	open  func(BlockOptions) (func(), error)
	close func() // takes its filters down
}

var bypass = struct {
	sync.Mutex
	cur        Bypass
	sessions   map[*liveSession]struct{}
	persistent *BlockOptions // the set this process installed, nil when none
}{sessions: map[*liveSession]struct{}{}}

// SetBypass says what the DPI bypass captures — before it starts, so its first
// packets already pass, and the zero value once it has stopped — and re-applies
// every block standing. A session block is replaced the way a tunnel's is: the
// new one up, then the old one down, so there is no moment without a block. A
// block that cannot be re-applied stays as it was; the error says so.
func SetBypass(b Bypass) error {
	bypass.Lock()
	defer bypass.Unlock()
	if bypass.cur.equal(b) {
		return nil
	}
	bypass.cur = b
	var errs []error
	for s := range bypass.sessions {
		o := s.o
		o.Bypass = b
		c, err := s.open(o)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		old := s.close
		s.o, s.close = o, c
		old()
	}
	// The persistent set only if it still stands: it can be taken down from
	// outside this process (the release script, the uninstaller), and putting
	// back a block the user released would leave the machine offline.
	if bypass.persistent != nil {
		if present, known := PersistentPresent(); known && !present {
			bypass.persistent = nil
		}
	}
	if p := bypass.persistent; p != nil {
		o := *p
		o.Bypass = b
		if err := installPersistent(o); err != nil {
			errs = append(errs, err)
		} else {
			bypass.persistent = &o
		}
	}
	return errors.Join(errs...)
}
