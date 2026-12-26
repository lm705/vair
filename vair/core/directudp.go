package core

import (
	"fmt"

	"vair/internal/directudp"
	"vair/internal/enginecfg"
)

// openDirectUDP starts the relay for the UDP that goes around the VPN
// (internal/directudp) and has the session's configurations use it. Without it
// a program's socket that began with a direct address would take the ones after
// it past the VPN, so a session does not start without it either.
func openDirectUDP(s *enginecfg.Session) (*directudp.Relay, error) {
	own, err := findFreePort()
	look := 0
	if err == nil {
		look, err = findFreePort()
	}
	var relay *directudp.Relay
	if err == nil {
		relay, err = directudp.Listen(directudp.Config{
			User: s.Hop.User, Pass: s.Hop.Pass, HeldUser: s.HeldUser(),
			Own: own, Look: look, Logf: vlog,
		})
	}
	if err != nil {
		return nil, fmt.Errorf("no free port for direct UDP: %w", err)
	}
	s.DirectUDP = &enginecfg.DirectUDP{Relay: relay.Port(), Own: own, Look: look}
	return relay, nil
}
