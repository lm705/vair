package core

import (
	"slices"
	"strings"
	"sync"
)

// What is switched on to keep traffic in and is not in force for the connection
// that is up. The connection stays: the bar and a system notification say what is
// missing.

// ProtectionGap is one of them, and why it is missing.
type ProtectionGap struct {
	What string `json:"what"`
	Why  string `json:"why"`
}

const (
	gapKillSwitch = "kill_switch" // nothing holds in what goes past the VPN
	gapPersistent = "persistent"  // nothing will, once the connection has ended
	gapIPv6       = "ipv6"        // IPv6 set to "Blocked" can leave past the tunnel
)

// gapsWith is gaps with what missing because of why, or not missing: "". The slice
// itself is not changed: others read it.
func gapsWith(gaps []ProtectionGap, what, why string) []ProtectionGap {
	gaps = slices.DeleteFunc(slices.Clone(gaps), func(g ProtectionGap) bool { return g.What == what })
	if why != "" {
		gaps = append(gaps, ProtectionGap{What: what, Why: why})
	}
	return gaps
}

func gapOf(gaps []ProtectionGap, what string) string {
	for _, g := range gaps {
		if g.What == what {
			return g.Why
		}
	}
	return ""
}

// gapsToShow are those that matter. The persistent block holds in what the tunnel's
// would, and persistent says it stands for this tunnel; with the tunnel's missing, that
// the persistent one is missing too says nothing more.
func gapsToShow(gaps []ProtectionGap, persistent bool) []ProtectionGap {
	if gapOf(gaps, gapKillSwitch) == "" {
		return gaps
	}
	if persistent && gapOf(gaps, gapPersistent) == "" {
		return gapsWith(gaps, gapKillSwitch, "")
	}
	return gapsWith(gaps, gapPersistent, "")
}

// noteGap records for the session that is up that what is missing because of err, or
// is in force: nil.
func (cm *connManager) noteGap(what string, err error) {
	why := ""
	if err != nil {
		why = err.Error()
	}
	cm.mu.Lock()
	f := cm.startedWith
	changed := f != nil && gapOf(f.gaps, what) != why
	if changed {
		f.gaps = gapsWith(f.gaps, what, why)
	}
	cm.mu.Unlock()
	if changed {
		state.broadcast(SSEEvent{Type: "conn_update", Payload: cm.snap()})
	}
}

// dropGaps forgets what is missing of a protection now has switched off.
func (cm *connManager) dropGaps(now AppSettings) {
	cm.mu.Lock()
	tun := cm.state.Mode == ModeTUN
	cm.mu.Unlock()
	if tun && !tunKillSwitchOf(now) || !tun && !now.ProxyKillSwitch {
		cm.noteGap(gapKillSwitch, nil)
	}
	if !persistentOf(now) {
		cm.noteGap(gapPersistent, nil)
	}
}

// gapsTold are the ones the user has been told of, until the protection is back or
// they disconnect: the next server of AUTO's has the same ones.
var gapsTold struct {
	sync.Mutex
	what map[string]bool
}

// tellGap shows the notification, whether a window of Vair is looked at or not. A
// variable for the tests.
var tellGap = func(text string) { go desktopNotify("Vair", text) }

// tellGaps notifies the user of what is missing and has not been told of yet.
func (cm *connManager) tellGaps() {
	cs := cm.snap()
	now, news := map[string]bool{}, []string{}
	gapsTold.Lock()
	for _, g := range cs.Gaps {
		key := string(cs.Mode) + " " + g.What
		if now[key] = true; !gapsTold.what[key] {
			news = append(news, notifyGap(g.What, cs.Mode))
		}
	}
	gapsTold.what = now
	gapsTold.Unlock()
	if len(news) > 0 {
		tellGap(strings.Join(news, ". "))
	}
}

func forgetGapsTold() {
	gapsTold.Lock()
	gapsTold.what = nil
	gapsTold.Unlock()
}
