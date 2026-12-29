package main

import (
	"encoding/json"
	"errors"
	"net/netip"
	"regexp"
	"time"

	"vair/helper/api"
	"vair/helper/dpirun"
)

// What the Linux helper and the Windows service share: the request handling
// that does not depend on how a tunnel is built or a block is put up.

// version is reported in the hello response. It is the protocol that decides
// compatibility; this is for humans reading logs.
const version = "3.1.5"

// writeTimeout bounds every write to a client.
//
// Without it a client that has stopped READING wedges the helper: the socket
// buffer fills, the write blocks forever, and it blocks while holding the
// session lock. That is not a hypothetical — a GUI that has stopped reading is
// exactly the case the lease exists to clean up after, so the cleanup path was
// the one guaranteed to hit it.
const writeTimeout = 5 * time.Second

// ruleSetName is the only shape of name accepted from the socket.
//
// Deliberately narrow. The helper builds the path itself, so a name is not
// supposed to be able to express one — and this is the check that makes that
// true rather than merely intended. No slash, no leading dot, no traversal, one
// extension, and a length a filesystem will not argue with.
var ruleSetName = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,63}\.srs$`)

func leaseDuration(sec int) time.Duration {
	if sec <= 0 {
		sec = api.DefaultLeaseSec
	}
	return time.Duration(sec) * time.Second
}

// leaseAwayGap is how late the lease watcher's one-second tick may come before
// it counts as the machine itself having been away — asleep, or a virtual
// machine held still by its host.
const leaseAwayGap = 3 * time.Second

// leaseAfterAway is the lease a client has once the machine is back: two pings'
// worth. While the machine was away the app could not ping either, and the
// watcher, ticking every second, woke before the app's ten-second ping did — so
// a freeze longer than the lease tore the tunnel down on waking. Measured in the
// test VM: a 25-second freeze, the tunnel and its kill-switch gone. A client
// that really stopped still loses its tunnel this long after the wake.
var leaseAfterAway = 2 * time.Duration(api.PingIntervalSec) * time.Second

// awayClock tells the lease watcher when its own ticks stopped coming.
type awayClock struct{ last time.Time }

// away reports the time since the previous tick and whether it was long enough
// for the machine to have been away.
func (a *awayClock) away(now time.Time) (time.Duration, bool) {
	gap := now.Sub(a.last)
	a.last = now
	return gap, gap > leaseAwayGap
}

// ifaceFromConfig pulls the interface name out of the validated config for
// reporting. The validator has already confirmed it is one of ours.
func ifaceFromConfig(raw []byte) string {
	var doc struct {
		Inbounds []struct {
			Type  string `json:"type"`
			Iface string `json:"interface_name"`
		} `json:"inbounds"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		return ""
	}
	for _, in := range doc.Inbounds {
		if in.Type == "tun" {
			return in.Iface
		}
	}
	return ""
}

// dnsFromConfig is the DNS server Windows is given for the tunnel's adapter: the
// address after its own ("" for a configuration that has none).
func dnsFromConfig(raw []byte) string {
	var doc struct {
		Inbounds []struct {
			Type    string   `json:"type"`
			Address []string `json:"address"`
		} `json:"inbounds"`
	}
	if json.Unmarshal(raw, &doc) != nil {
		return ""
	}
	for _, in := range doc.Inbounds {
		if in.Type != "tun" {
			continue
		}
		for _, a := range in.Address {
			if p, err := netip.ParsePrefix(a); err == nil && p.Addr().Is4() {
				return p.Addr().Next().String()
			}
		}
	}
	return ""
}

// engineLevel maps an engine's own prefix onto the app's log levels so the
// panel filters behave the same as they do when the GUI spawns the engine
// itself — as words, see dpirun.LogLevel.
func engineLevel(line string) string { return dpirun.LogLevel(line) }

// lastWords is why an engine ended, by the last lines it wrote; otherwise is
// for one that wrote none.
func lastWords(tail []string, otherwise string) error {
	why := otherwise
	if n := len(tail); n > 0 {
		why = tail[n-1]
	}
	if len(why) > 200 {
		why = "..." + why[len(why)-200:]
	}
	return errors.New(why)
}

// addToTail keeps the last few lines of an engine's output.
func addToTail(tail []string, line string) []string {
	tail = append(tail, line)
	if len(tail) > 8 {
		tail = tail[len(tail)-8:]
	}
	return tail
}
