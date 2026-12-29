package core

import (
	"fmt"
	"regexp"
	"slices"
	"sync"

	"vair/internal/directudp"
	"vair/internal/enginecfg"
	"vair/internal/logbuf"
)

// openDirectUDP starts the relay for the UDP that goes around the VPN
// (internal/directudp) and has the session's configurations use it. Without it
// a program's socket that began with a direct address would take the ones after
// it past the VPN, so a session does not start without it either.
func openDirectUDP(s *enginecfg.Session) (*directudp.Relay, error) {
	d := &enginecfg.DirectUDP{}
	own, err := findFreePort()
	look := 0
	if err == nil {
		look, err = findFreePort()
	}
	var relay *directudp.Relay
	if err == nil {
		relay, err = directudp.Listen(directudp.Config{
			User: s.Hop.User, Pass: s.Hop.Pass, Kind: udpKinds(s.OwnerUser, d),
			Own: own, Look: look, Logf: vlog,
		})
	}
	if err != nil {
		return nil, fmt.Errorf("no free port for direct UDP: %w", err)
	}
	d.Relay, d.Own, d.Look = relay.Port(), own, look
	s.DirectUDP = d
	udpRelays.Lock()
	udpRelays.open = append(slices.DeleteFunc(udpRelays.open, (*directudp.Relay).Closed), relay)
	udpRelays.Unlock()
	return relay, nil
}

// udpKinds finds what the configuration means by a login.
func udpKinds(user func(int) string, d *enginecfg.DirectUDP) func(string) (directudp.Kind, bool) {
	var mu sync.Mutex
	known := map[string]directudp.Kind{}
	return func(name string) (directudp.Kind, bool) {
		mu.Lock()
		defer mu.Unlock()
		if k, ok := known[name]; ok {
			return k, true
		}
		for i, o := range d.Owners() {
			if user(i) != name {
				continue
			}
			k := directudp.Kind{Tag: enginecfg.OwnerTag(i), All: o.All, Held: o.Held}
			if o.Programs != nil {
				var patterns []*regexp.Regexp
				for _, p := range o.Programs {
					if re, err := regexp.Compile(p); err == nil {
						patterns = append(patterns, re)
					}
				}
				k.Program = func(path string) bool {
					return o.Not != slices.ContainsFunc(patterns, func(re *regexp.Regexp) bool { return re.MatchString(path) })
				}
			}
			known[name] = k
			return k, true
		}
		return directudp.Kind{}, false
	}
}

var udpRelays struct {
	sync.RWMutex
	open []*directudp.Relay
}

// lineForUser gives a line of the engine that chooses the routes to the relays, which
// learn there whose a socket is, and reports whether anybody else is to have it: with
// rules about programs a tunnel's sing-box says more than the settings ask for
// (relayDirectUDP).
func lineForUser(src string, raw []byte) bool {
	if src != "singbox" {
		return true
	}
	udpRelays.RLock()
	for _, r := range udpRelays.open {
		r.Heard(raw)
	}
	udpRelays.RUnlock()
	if !logbuf.IsInfo(src, raw) {
		return true
	}
	settingsMu.RLock()
	defer settingsMu.RUnlock()
	return appSettings.singboxLogLevel() != "warn"
}
