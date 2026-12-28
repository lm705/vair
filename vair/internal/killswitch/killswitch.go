// Package killswitch puts up and takes down the blocks that hold traffic in: the
// persistent one, which outlives the program, and a session's own, which goes
// with it. On Windows both are filters of the Windows Filtering Platform, put up
// by the helper service or by this program as administrator; on Linux the
// session's is the helper's nftables table and there is no persistent one.
//
// When to block is core's decision, from the settings and the connection.
package killswitch

import (
	"errors"
	"sync"
	"sync/atomic"
	"time"

	"vair/helper/api"
	"vair/internal/osutil"
	"vair/internal/tunclient"
)

// What the package tells the program and asks it; core sets these before
// anything is blocked.
var (
	// Logf receives what there is to say about the blocks.
	Logf = func(level, format string, args ...interface{}) {}
	// Changed is told that a block went up or came down on the package's own
	// account, not in a call the program made.
	Changed = func() {}
	// LiveTunnel is the helper connection of the session that is up, if any.
	LiveTunnel = func() *tunclient.Client { return nil }
	// Unattended says nobody is there to answer a prompt: Windows is ending the
	// session.
	Unattended = func() bool { return false }
)

// Policy is what the program lets past its blocks.
type Policy struct {
	// Apps are the programs let out on their own: the engines, and this one.
	// The helper service goes by its own installation instead.
	Apps []string
	// LAN lets the local network through.
	LAN bool
	// V6Around leaves IPv6 outside a session's block, for "IPv6 around the
	// tunnel". The block that stays after the tunnel has nothing to say
	// "around" of and ignores it.
	V6Around bool
	// Servers are the VPN server's addresses, for BlockIPv6.
	Servers []string
}

// stray is the case the marker cannot describe: the firewall is
// blocking and the file that knows how to undo it is gone. Older builds deleted
// it on a failed restore, which left the machine shut with nothing on screen to
// press — the red chip is drawn from the marker, and there was no marker.
//
// Set by a reading of the actual firewall, never by guesswork, and only where
// the block can be attributed to us (see FindStray).
var stray atomic.Bool

// SetStrayForTest says a block stands with no record of it.
func SetStrayForTest(yes bool) { stray.Store(yes) }

// Standing answers "is traffic blocked right now" for everything that has
// to draw or decide from it — the chip, the session panel, the message on a
// tunnel that carries nothing.
func Standing() bool { return Held() || stray.Load() }

// The tunnel's block when the helper runs the tunnel: the Linux helper's
// nftables table, the Windows service's WFP filters — asked for over the
// connection that owns the tunnel. The block follows the setting at once, and a
// teardown hands it to the next tunnel instead of taking it down
// (tunclient.StopForHandover).

// keptBlock notes a block the last teardown left for its successor, so a
// disconnect knows there is one to end — the helper would take it down by
// itself after BlockHandoverSec, but a user who pressed Disconnect is not a
// successor, and waiting leaves their machine offline for that long.
var keptBlock struct {
	sync.Mutex
	grace *osutil.AwakeTimer // until it goes by itself; nil when none is kept
	// asking: the helper went away with the block up, and what became of the
	// block is not known yet (ServiceLost).
	asking bool
}

func NoteKept() {
	keptBlock.Lock()
	defer keptBlock.Unlock()
	noteKeptLocked()
}

func noteKeptLocked() {
	forgetKeptLocked()
	var t *osutil.AwakeTimer
	t = osutil.AfterAwake(api.BlockHandoverSec*time.Second, func() {
		keptBlock.Lock()
		defer keptBlock.Unlock()
		if keptBlock.grace == t {
			keptBlock.grace = nil
		}
	})
	keptBlock.grace = t
}

func forgetKeptLocked() {
	if keptBlock.grace != nil {
		keptBlock.grace.Stop()
		keptBlock.grace = nil
	}
}

// keptLocked says a block was handed over less than BlockHandoverSec ago —
// still standing in the helper, waiting for a successor — or left standing by a
// helper that is gone.
func keptLocked() bool {
	return keptBlock.asking || keptBlock.grace != nil
}

func keptRecently() bool {
	keptBlock.Lock()
	defer keptBlock.Unlock()
	return keptLocked()
}

// askEvery is how often the helper is asked after a loss. A variable for the
// tests.
var askEvery = time.Second

// ServiceLost is told that the connection of h's tunnel ended by itself. A block
// outlives the helper that put it up (wfp.OpenStanding, the nftables table) and
// stands until the helper is back and its grace is over. So the helper is asked
// until it answers — on Windows asking is also what starts it again — and
// until then the block is shown as standing.
func ServiceLost(h *tunclient.Client) {
	if !h.HoldsBlock() {
		return
	}
	keptBlock.Lock()
	keptBlock.asking = true
	keptBlock.Unlock()
	for start := time.Now(); ; time.Sleep(askEvery) {
		if !keptAsking() || LiveTunnel() != nil {
			break // released, or taken over by the next tunnel
		}
		stands, err := sessionBlockStands()
		if err != nil {
			// On Linux a stopped helper reads as none installed, and one that
			// crashed is back within seconds.
			if tunclient.Installed() || time.Since(start) < time.Minute {
				continue
			}
		}
		keptBlock.Lock()
		forgetKeptLocked()
		if stands {
			noteKeptLocked()
		}
		keptBlock.Unlock()
		break
	}
	keptBlock.Lock()
	keptBlock.asking = false
	keptBlock.Unlock()
	Changed()
}

func keptAsking() bool {
	keptBlock.Lock()
	defer keptBlock.Unlock()
	return keptBlock.asking
}

func sessionBlockStands() (bool, error) {
	h, done, err := tunclient.ForKeptBlock()
	if err != nil {
		return false, err
	}
	defer done()
	st, err := h.QuickBlockState()
	if errors.Is(err, tunclient.ErrNoBlockState) {
		return false, nil
	}
	return st.Session, err
}

func helperEngage(p Policy) error {
	h := LiveTunnel()
	if h != nil && h.HoldsBlock() {
		return nil
	}
	err := errNotTheHelpers
	if h != nil {
		err = h.SetKillSwitch(true, p.LAN, p.V6Around)
	}
	if err != nil {
		Logf("error", "kill-switch: could not put the block up for this session: %v", err)
		return err
	}
	Logf("info", "kill-switch: on for this session — nothing leaves outside the tunnel")
	return nil
}

// errNotTheHelpers: the service was installed while a tunnel of this program's own
// was up.
var errNotTheHelpers = errors.New("this tunnel was started without the Vair service")

func helperRelease() {
	if h := LiveTunnel(); h != nil {
		if h.HoldsBlock() {
			if err := h.SetKillSwitch(false, false, false); err != nil {
				Logf("warn", "kill-switch: could not take the block down: %v", err)
			}
		}
		return
	}
	keptBlock.Lock()
	kept := keptLocked()
	forgetKeptLocked()
	keptBlock.Unlock()
	if !kept {
		return
	}
	h, done, err := tunclient.ForKeptBlock()
	if err != nil {
		return // the helper takes it down itself when the grace runs out
	}
	defer done()
	if err := h.SetKillSwitch(false, false, false); err != nil {
		Logf("warn", "kill-switch: could not take down the block kept for the next tunnel: %v", err)
		return
	}
	keptBlock.Lock()
	keptBlock.asking = false
	keptBlock.Unlock()
}

func helperHeld() bool {
	h := LiveTunnel()
	return h != nil && h.HoldsBlock()
}
