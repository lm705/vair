package core

import (
	"net"
	"sort"
	"strconv"
	"strings"
	"sync"

	"vair/internal/osutil"
)

// What is talking to the internet WITHOUT going through us.
//
// The live list next door can only show connections that came through our own
// listener, and in proxy mode that is a choice each program makes: anything
// using raw sockets — a game, an updater, a client with its own network stack —
// never touches the proxy and so never appears. Which makes the panel useless
// for precisely the question people open it with: this program behaves oddly
// with the VPN on, what is it actually talking to?
//
// So this reads the machine's own TCP table instead, the one the program lookup
// already uses, and reports the connections that are NOT ours. It is an
// observation of the operating system, not of our traffic: nothing is
// intercepted, nothing is redirected, and turning the whole thing off (the
// panel's recording switch) turns this off with it.
//
// Three honest limits:
//
//   - TCP only, over IPv4 and IPv6. UDP has no connection to enumerate, so a
//     game's UDP traffic — and QUIC, which is UDP — is still invisible here,
//     though the TCP it opens alongside is not.
//   - A program of another user or of the system shows its address but not its
//     name, unless Vair runs as administrator or root.
//   - In TUN mode the list is usually empty, and correctly so: everything is
//     inside the tunnel by construction. It answers a proxy-mode question.

// BypassRow is one connection that did not go through the proxy.
type BypassRow struct {
	Process string `json:"process"`
	Dest    string `json:"dest"`
	Name    string `json:"name"` // reverse-resolved host, when there is one
	State   string `json:"state"`
	Count   int    `json:"count"` // connections folded into this row
}

// bypassSkip is what never counts as "going around us": the loopback traffic
// that IS us, and the connections our own engines make — the one to the VPN
// server is the tunnel itself, not a leak around it.
func bypassSkip(remote net.IP, process string) bool {
	if remote == nil || remote.IsLoopback() || remote.IsUnspecified() {
		return true
	}
	switch strings.TrimSuffix(strings.ToLower(process), ".exe") {
	case "vair", "xray", "sing-box", "vair-helper":
		return true
	}
	return false
}

// BypassConnections lists the machine's TCP connections that are not going
// through Vair, folded by program and destination.
func BypassConnections() []BypassRow {
	if !connectionsWatched() {
		// Frozen, like the other two: the panel keeps the last picture instead of
		// emptying itself the moment the switch is flipped.
		bypassLast.Lock()
		defer bypassLast.Unlock()
		return bypassLast.rows
	}
	byKey := map[string]*BypassRow{}
	var order []string
	for _, c := range osutil.TCPConns() {
		if bypassSkip(c.Remote, c.Program) {
			continue
		}
		dest := net.JoinHostPort(c.Remote.String(), strconv.Itoa(c.Port))
		key := c.Program + "\x00" + dest
		if e, ok := byKey[key]; ok {
			e.Count++
			continue
		}
		e := &BypassRow{Process: c.Program, Dest: dest, Name: reverseName(c.Remote.String()), State: c.State, Count: 1}
		byKey[key] = e
		order = append(order, key)
	}
	out := make([]BypassRow, 0, len(order))
	for _, k := range order {
		out = append(out, *byKey[k])
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Process != out[j].Process {
			return out[i].Process < out[j].Process
		}
		return out[i].Dest < out[j].Dest
	})
	bypassLast.Lock()
	bypassLast.rows = out
	bypassLast.Unlock()
	return out
}

// bypassLast keeps the most recent answer, so switching recording off leaves the
// table showing what it showed rather than going blank.
var bypassLast = struct {
	sync.Mutex
	rows []BypassRow
}{}

// clearBypassSnapshot drops the frozen picture, so the panel's clear button
// empties this table too rather than leaving one of three behind.
func clearBypassSnapshot() {
	bypassLast.Lock()
	bypassLast.rows = nil
	bypassLast.Unlock()
}
