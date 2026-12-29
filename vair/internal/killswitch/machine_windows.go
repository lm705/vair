package killswitch

import (
	"errors"
	"fmt"
	"time"

	"vair/helper/wfp"
	"vair/helper/winsys"

	"vair/internal/osutil"
	"vair/internal/tunclient"
)

// The kill-switch's filters are put up and taken down by helper/wfp, which the
// Windows helper service runs as well. With the service installed the operations
// are the service's: the app has no rights to the filtering engine, and asks.

// Machine is everything the package does to the computer, gathered so that a
// test can stand in for all of it.
type Machine struct {
	// Install, Remove and Present are the persistent block's.
	Install func(wfp.BlockOptions) error
	Remove  func() error
	Present func() (present, known bool)
	// Open puts a session's filters up and returns what takes them down.
	Open func(wfp.BlockOptions) (func(), error)
	// LUID is the tunnel interface as the filters name it.
	LUID func(iface string) (uint64, error)
	// Available says whether any of this can be done: by the service, or by
	// this program when it runs as administrator.
	Available func() bool
	// Elevate takes the block down through a UAC prompt.
	Elevate func()
	// After is time.AfterFunc.
	After func(time.Duration, func()) interface{ Stop() bool }

	// The Windows Firewall profiles and rules a block from before 2.7.0 lives
	// in. With the service installed changing them is nothing for the app to do:
	// the service takes such a block down with the persistent one.
	SetOutbound    func(profile, action string) error
	SetAllOutbound func(action string) error
	RemoveRules    func()
	// RulesPresent says our rules are there, FirewallBlocking whether any
	// profile refuses outbound traffic by default and whether it could be read:
	// "no" and "cannot tell" lead to opposite actions when it is whether to
	// throw away the only record of a standing block.
	RulesPresent     func() bool
	FirewallBlocking func() (blocking, known bool)
}

var machine Machine

func init() {
	machine = Machine{
		Install:   installPersistentBlock,
		Remove:    removePersistentBlock,
		Present:   persistentBlockPresent,
		Open:      wfp.OpenSession,
		LUID:      waitLUID,
		Available: func() bool { return tunclient.Installed() || osutil.Privileged() },
		Elevate:   releaseBlockElevated,
		After:     func(d time.Duration, f func()) interface{ Stop() bool } { return time.AfterFunc(d, f) },
		SetOutbound: func(profile, action string) error {
			if tunclient.Installed() {
				return nil
			}
			return winsys.SetOutboundFor(profile, action)
		},
		SetAllOutbound: func(action string) error {
			if tunclient.Installed() {
				return nil
			}
			return winsys.SetOutbound(action)
		},
		RemoveRules: func() {
			if !tunclient.Installed() {
				winsys.RemoveLegacyRules()
			}
		},
		RulesPresent:     func() bool { yes, _ := winsys.LegacyRulesPresent(); return yes },
		FirewallBlocking: winsys.AnyProfileBlocking,
	}
}

// ChangeMachineForTest lets a test put its own operations in; the returned
// function puts the real ones back.
func ChangeMachineForTest(change func(*Machine)) (restore func()) {
	old := machine
	change(&machine)
	return func() { machine = old }
}

// ForgetForTest drops what the last test left of a session's block at the
// service.
func ForgetForTest() {
	svcProxyBlock.Store(false)
	keptBlock.Lock()
	keptBlock.at, keptBlock.asking = time.Time{}, false
	keptBlock.Unlock()
}

// AskOftenForTest shortens the wait between questions to a service that is away.
func AskOftenForTest() (restore func()) {
	old := askEvery
	askEvery = 5 * time.Millisecond
	return func() { askEvery = old }
}

func installPersistentBlock(o wfp.BlockOptions) error {
	if !tunclient.Installed() {
		return wfp.InstallPersistent(o)
	}
	h, err := tunclient.Control()
	if err != nil {
		return err
	}
	// The service builds the policy itself — the programs it lets out are the
	// ones in its own install directory, the tunnel the one it runs. What it is
	// told is whether the local network may pass.
	_, err = h.SetPersistentBlock(true, o.LAN)
	return err
}

// removePersistentBlock takes our filters down — and, through the service,
// a Windows Firewall block of a build before 2.7.0 with them.
func removePersistentBlock() error {
	if !tunclient.Installed() {
		return wfp.RemovePersistent()
	}
	h, err := tunclient.Control()
	if err != nil {
		return err
	}
	_, err = h.SetPersistentBlock(false, false)
	return err
}

func persistentBlockPresent() (present, known bool) {
	if !tunclient.Installed() {
		return wfp.PersistentPresent()
	}
	h, err := tunclient.Control()
	if err != nil {
		return false, false
	}
	st, err := h.QuickBlockState()
	if err != nil {
		return false, false
	}
	return st.Persistent, st.Known
}

// luidWait bounds the wait for a fresh tunnel's adapter, as in the service: Windows
// makes it a moment after the engine has started, or many seconds.
const luidWait = 10 * time.Second

func waitLUID(iface string) (uint64, error) {
	deadline := time.Now().Add(luidWait)
	for {
		luid, err := wfp.InterfaceLUID(iface)
		if err == nil || time.Now().After(deadline) {
			return luid, err
		}
		time.Sleep(200 * time.Millisecond)
	}
}

var errNoAdapter = errors.New("Windows has not made the tunnel's adapter")

// blockOptions is the policy as the filters take it, for the tunnel on iface;
// "" is a block with no tunnel to let through.
func blockOptions(iface string, p Policy) (wfp.BlockOptions, error) {
	o := wfp.BlockOptions{Apps: p.Apps, LAN: p.LAN}
	if iface != "" {
		luid, err := machine.LUID(iface)
		if err != nil {
			return o, fmt.Errorf("%w: %w", errNoAdapter, err)
		}
		o.Tunnel = luid
	}
	return o, nil
}
