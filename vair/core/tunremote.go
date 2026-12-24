package core

import (
	"vair/internal/killswitch"
	"vair/internal/tunclient"
)

// tunStopper is a TUN engine we do not own the process of.
//
// It exists so teardown has one thing to call regardless of where the engine
// runs: as our child (Windows) or inside the privileged helper (Linux). The
// interface is deliberately tiny — starting is platform-specific enough to be
// worth its own code, stopping is not.
type tunStopper interface {
	// Stop tears the tunnel down and returns when it is gone.
	Stop() error
	// Close releases the transport. Safe to call after Stop.
	Close()
}

// stopRemoteTunnel asks the helper to take the tunnel down — the interface, the
// routes, its nftables rules — and closes the connection to it. Closing alone
// would do it too, a dropped owner being a teardown; asking brings back what
// went wrong.
//
// The kill-switch's block stays for the next tunnel, as the Windows block does
// (killswitch.HandOver): most teardowns are a switch. A disconnect takes it down
// right after (endConnection).
func stopRemoteTunnel(t tunStopper) {
	defer t.Close()
	stop := t.Stop
	if h, ok := t.(*tunclient.Client); ok {
		stop = func() error {
			kept, err := h.StopForHandover()
			if kept {
				killswitch.NoteKept()
			}
			return err
		}
	}
	if err := stop(); err != nil {
		vlog("warn", "helper stop: %v", err)
	}
}
