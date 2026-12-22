// Package sysproxy points the system's proxy setting at Vair's local listener and
// puts back what was there. When to do either is core's decision.
//
// Pointing the OS at our local listener is one idea with two very different
// implementations. Windows has a single registry switch that nearly everything
// honours. Linux has no such switch at all: GNOME and KDE each keep their own
// setting, they reach GIO apps and browsers set to "use system settings", and
// command-line tools read the environment instead. So the operation lives
// behind a backend interface, and core's Capabilities.SystemProxyBackend tells
// the UI which one is driving — the difference in reach is something users must
// be told, not something to paper over.
package sysproxy

import (
	"encoding/json"
	"fmt"
	"os"

	"vair/internal/osutil"
)

// backend applies and reverts the OS-level proxy setting.
type backend interface {
	// name identifies the backend for Capabilities / the UI: "wininet",
	// "gsettings", "kde" or "none".
	name() string
	// available reports whether this machine can actually be driven.
	available() bool
	// set points the OS at host:port and returns a snapshot of the settings it
	// overwrote. Each backend renders proxyBypass and the sites that go around
	// the proxy in its own syntax.
	set(host string, port int, sites []string) (snapshot, error)
	// revert puts back what set found. The snapshot may be empty (an older lock
	// file, or a backend with nothing to remember), which must mean "turn the
	// proxy off" rather than "do nothing".
	revert(snap snapshot) error
	// pointsAt answers whether the OS proxy currently points at host:port. It is
	// asked rather than "read me the settings" so each backend can compare in
	// its own terms — the same address is spelled differently in the registry,
	// in GSettings and in kioslaverc, and normalising three syntaxes in one
	// place is how a guard ends up fighting a proxy that was never wrong.
	//
	// An error means "could not tell", which callers must treat as "leave it
	// alone" rather than as a mismatch.
	pointsAt(host string, port int) (bool, error)
}

// snapshot is opaque backend-specific state: whatever revert needs to put
// the machine back exactly as it was.
//
// It exists because the obvious implementation is wrong in a way users notice
// weeks later. Reverting by DISABLING the proxy silently discards a setting the
// user may have had before Vair ever ran — a corporate proxy, a PAC URL — and
// they have no reason to connect its loss to a VPN client they disconnected. So
// every backend records what it overwrote and puts that back.
type snapshot map[string]string

// proxyBypass is what must never go through the proxy. Each rule carries both
// renderings on one line rather than being translated at runtime, because the
// two syntaxes are not mechanically convertible: WinINET matches textual
// wildcards and has no idea what a CIDR block is, while GNOME wants real
// prefixes and would treat "10.*" as a hostname. A translator would have to
// guess the mask from the number of octets, and get 172.16.0.0/12 wrong.
// And one rule can need several wildcards where the other needs one prefix:
// 172.16.0.0/12 is sixteen second octets, and "172.16.*" — which is what this
// list used to say — covered exactly one of them, leaving 172.17 through
// 172.31 pointed at the proxy. The tunnel's own address lives in that range.
var proxyBypass = []bypassRule{
	{win: []string{"localhost"}, unix: "localhost"},
	{win: []string{"127.*"}, unix: "127.0.0.0/8"},
	{win: []string{"10.*"}, unix: "10.0.0.0/8"},
	{win: []string{
		"172.16.*", "172.17.*", "172.18.*", "172.19.*",
		"172.20.*", "172.21.*", "172.22.*", "172.23.*",
		"172.24.*", "172.25.*", "172.26.*", "172.27.*",
		"172.28.*", "172.29.*", "172.30.*", "172.31.*",
	}, unix: "172.16.0.0/12"},
	{win: []string{"192.168.*"}, unix: "192.168.0.0/16"},
	// Link-local: a machine talking to 169.254.x.x has no router, and a proxy
	// is the last thing that can help it.
	{win: []string{"169.254.*"}, unix: "169.254.0.0/16"},
	{win: []string{"*.local"}, unix: "*.local"},
}

type bypassRule struct {
	win  []string
	unix string
}

//lint:ignore U1000 the Windows backend uses this; the Linux one uses bypassUnix
func bypassWin(sites []string) []string {
	out := make([]string, 0, len(proxyBypass)+16)
	for _, r := range proxyBypass {
		out = append(out, r.win...)
	}
	return append(out, siteBypass(sites, true)...)
}

//lint:ignore U1000 the Linux backends use this; Windows uses bypassWin
func bypassUnix(sites []string) []string {
	out := make([]string, 0, len(proxyBypass))
	for _, r := range proxyBypass {
		if r.unix != "" {
			out = append(out, r.unix)
		}
	}
	return append(out, siteBypass(sites, false)...)
}

// siteBypass is the sites that go around the proxy, formatted for the skip list:
// each name twice — the host and its subdomains — in each backend's own form
// (WinINET "example.com"/"*.example.com", GNOME "example.com"/".example.com").
//
// The list is bounded. WinINET stops reading ProxyOverride somewhere past two
// thousand characters, and the sets a DPI bypass covers run to hundreds of
// names. The caller must be able to live without the ones that do not fit.
func siteBypass(sites []string, win bool) []string {
	var out []string
	budget := siteBypassBudget
	for _, d := range sites {
		sub := "." + d
		if win {
			sub = "*." + d
		}
		if budget -= len(d) + len(sub) + 2; budget < 0 {
			break
		}
		out = append(out, d, sub)
	}
	return out
}

// siteBypassBudget is how many characters of the skip list the sites may take.
const siteBypassBudget = 1500

// lockPath marks that WE currently have the system proxy enabled. Written
// when we set it, removed when we unset it. If it survives to the next startup
// the app was killed or the machine went down without a clean disconnect — see
// ClearStale.
func lockPath() string { return osutil.RuntimePath("proxy.active") }

// lock is the content of that file. It carries the snapshot because the
// case it exists for — a crash — is exactly the case where the snapshot is no
// longer in memory. The next launch reads it and restores the user's settings
// instead of leaving them on whatever Vair last wrote.
type lock struct {
	Backend  string   `json:"backend"`
	Addr     string   `json:"addr"`
	Snapshot snapshot `json:"snapshot,omitempty"`
}

func readLock() (lock, bool) {
	data, err := os.ReadFile(lockPath())
	if err != nil {
		return lock{}, false
	}
	var l lock
	// A 2.2.0-or-earlier lock file is the bare "127.0.0.1:8080" string, not
	// JSON. It has no snapshot, so reverting from it can only mean "off" — the
	// same behaviour that version had. Recognising it still matters: it means we
	// clean up after an upgrade instead of leaving the machine pointed at a
	// listener that no longer exists.
	if json.Unmarshal(data, &l) != nil {
		return lock{Addr: string(data)}, true
	}
	return l, true
}

// applied is the local port the system proxy currently points at, or 0
// when we haven't set it. Skipping a redundant re-apply is what makes switching
// between configs on the same port feel instant: on Windows it avoids three
// registry writes plus a settings-changed broadcast to every top-level window.
//
// Only touched from the connect/disconnect paths, which are serialised by
// cm.actionMu (plus ClearStale at startup, before any connection), so it
// needs no lock of its own.
var applied int

// Set points the system proxy at our listener on port; sites go around
// it.
func Set(port int, sites []string) error {
	if applied == port {
		return nil // already pointed here
	}
	b := current()
	if !b.available() {
		return fmt.Errorf("system proxy: no supported backend on this desktop")
	}
	// A lock file already here means a previous set is still in force, so what
	// b.set is about to read as "the current settings" is OUR OWN configuration,
	// not the user's. Keep the first snapshot: it is the only one that describes
	// the machine as we found it.
	prev, hadPrev := readLock()
	snap, err := b.set("127.0.0.1", port, sites)
	if err != nil {
		return err
	}
	if hadPrev && prev.Backend == b.name() && len(prev.Snapshot) > 0 {
		snap = prev.Snapshot
	}
	// Record that the proxy is ours and active, so a dirty shutdown can be
	// detected and recovered from on the next launch.
	os.MkdirAll(osutil.AppDir(), 0o755) //nolint:errcheck
	if data, err := json.Marshal(lock{
		Backend:  b.name(),
		Addr:     fmt.Sprintf("127.0.0.1:%d", port),
		Snapshot: snap,
	}); err == nil {
		// Durable, because this file is the way back: it holds the proxy the
		// user had before ours, and a start after a crash reads it to put that
		// proxy back. A torn copy would leave the machine pointing at a
		// listener that no longer exists.
		osutil.WriteFileDurable(lockPath(), data, 0o600) //nolint:errcheck
	}
	applied = port
	return nil
}

// Reapply writes our address back into the OS setting after somebody
// else overwrote it.
//
// Deliberately not Set: that one snapshots what it finds so the
// user's settings can be restored later, and what it would find here is the
// hijacker's value. The original snapshot — the machine as we first found it —
// stays in the lock file untouched, which is the whole point.
func Reapply(port int, sites []string) error {
	b := current()
	if !b.available() {
		return nil
	}
	_, err := b.set("127.0.0.1", port, sites)
	return err
}

// Unset undoes only a proxy WE set — this session, or a stale one
// from a dirty shutdown, which the lock file records. In non-system-proxy mode
// we never touched the OS setting, and clearing it would clobber the user's own.
func Unset() {
	lock, had := readLock()
	if applied == 0 && !had {
		return
	}
	b := current()
	// A lock written by a different backend is not ours to undo: the user has
	// switched desktop session since (GNOME to KDE, say), and applying a GNOME
	// snapshot through kwriteconfig would write nonsense. Drop the stale file
	// and leave that desktop's settings alone.
	if lock.Backend == "" || lock.Backend == b.name() {
		b.revert(lock.Snapshot) //nolint:errcheck
	}
	os.Remove(lockPath()) //nolint:errcheck
	applied = 0
}

// Port is the local port the system proxy points at, 0 when it is not
// ours.
func Port() int { return applied }

// PointsAt answers whether the system proxy is at our port now. An
// error means "could not tell".
func PointsAt(port int) (bool, error) { return current().pointsAt("127.0.0.1", port) }

// Available reports whether this desktop has a proxy setting to drive,
// and Backend names what drives it: "wininet", "gsettings", "kde" or
// "none".
func Available() bool { return current().available() }
func Backend() string { return current().name() }

// ClearStale runs at startup: if the lock file outlived the process that
// wrote it, the machine is still pointed at a listener that no longer exists.
//
// It reports whether there was one.
func ClearStale() bool {
	if _, err := os.Stat(lockPath()); err != nil {
		return false
	}
	Unset()
	return true
}
