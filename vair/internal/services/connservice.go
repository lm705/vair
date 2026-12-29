// Package services holds the objects the frontend calls.
//
// They are deliberately thin: each method translates a request into one call
// into core (or into internal/shell for anything that touches the system) and
// hands back the result. Logic that belongs to the program rather than to the
// interface lives in core — a service that starts making decisions is a service
// in the wrong package.
//
// Wails derives a binding id from the package path, so moving a service between
// packages changes every id and requires regenerating frontend/bindings.
package services

import "vair/core"

// ConnService exposes connect/disconnect/state to the frontend. Live state
// changes also arrive via the "conn_update" Wails event.
type ConnService struct{}

// Connect starts a connection to row idx of the table's tab; raw is the
// configuration the table showed there. mode is "proxy" (default) or "tun".
// Returns why it did not when the connection bar does not say it: a connection
// that is up stays, and the bar is its own.
func (c *ConnService) Connect(idx int, raw, mode string) string {
	return core.Connect(idx, raw, mode)
}

// Prepare is told of the row whose connect button the pointer rests on: its engine
// is started beside the connection that is up, so that a click finds it running.
// Nothing is sent to the server before the click.
func (c *ConnService) Prepare(idx int, raw, mode string) { core.PrepareConnect(idx, raw, mode) }

// Reconnect makes the current connection again, to the same server or chain in
// the same mode, with the settings as they are now. Returns why it did not, as
// Connect does.
func (c *ConnService) Reconnect() string { return core.Reconnect() }

// Disconnect tears down the current connection.
func (c *ConnService) Disconnect() {
	core.Disconnect()
}

// ReleaseBlock is the red "traffic blocked" button: it opens the firewall even
// when there is no connection to disconnect from and no marker left to work
// from — the case where the ordinary release quietly did nothing.
func (c *ConnService) ReleaseBlock() { core.ForceReleaseBlock() }

// State returns the current connection state.
func (c *ConnService) State() core.ConnState {
	return core.ConnSnapshot()
}

// SessionInfo is what the running session was actually built with — the panel
// behind the mark on the connection bar. Answers from the settings when nothing
// is running, which is the same question asked in advance.
func (c *ConnService) SessionInfo() core.SessionInfoDTO { return core.SessionInfo() }

// LastKey is the key of the row the "last" badge goes to.
func (c *ConnService) LastKey() string { return core.LastConnectedKey() }

// CheckExit fetches the public exit IP/geo through the live tunnel (the
// conn-bar "check IP" chip). Synchronous, ~8s cap.
func (c *ConnService) CheckExit() core.ExitInfo {
	return core.CheckExit()
}

// PingLive measures the round trip through the live connection, in ms (-1:
// no answer). The connection bar's ping.
func (c *ConnService) PingLive() int64 {
	return core.PingLive()
}

// ConnectChain connects the given entries as a chain, in the order given:
// idxs[0] is the entry hop, idxs[last] the exit; raws are the same
// configurations, index for index. Returns "" on success or a human-readable
// rejection.
func (c *ConnService) ConnectChain(idxs []int, raws []string, mode string) string {
	return core.ConnectChain(idxs, raws, mode)
}

// PermanentExit is the last server of every connection, chosen in a row's menu.
func (c *ConnService) PermanentExit() core.ExitServer { return core.PermanentExit() }

// SetPermanentExit makes the server of a link that one, "" none. Returns why it
// cannot be.
func (c *ConnService) SetPermanentExit(raw string) string { return core.SetPermanentExit(raw) }

// AppInfo reports engine availability + elevation (gates the TUN mode pill).
func (c *ConnService) AppInfo() core.AppInfo { return core.GetAppInfo() }

// RestartAdmin acquires the privileges TUN needs (the "requires admin ↗" chip).
// The METHOD name stays as it is: renaming it would rename the generated
// binding and force a frontend change for nothing. What it calls is now
// platform-neutral — see core.EnsurePrivilege.
func (c *ConnService) RestartAdmin() string { return core.EnsurePrivilege() }
