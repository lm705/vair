package dpi

import (
	"context"
	"net/http"
	"time"

	"vair/internal/link"
)

// What the bypass needs from the program. core sets these before anything runs
// (core/dpihooks.go); every one of them is set.
var (
	Logf func(level, format string, args ...any)
	// Load is a copy of the settings; Change edits them, stores them and shows
	// them to the windows, which send their whole copy back with the next change
	// they make.
	Load   func() Settings
	Change func(edit func(*Settings)) (old, now Settings)
	// Emit sends an event to the windows.
	Emit func(event string, payload any)

	// Session is the VPN connection at this moment; Carries, whether traffic gets
	// through it; Reconnect connects it again, or says that a reconnect is due.
	Session   func() SessionState
	Carries   func() bool
	Reconnect func(why string)

	// OpenTab are the configurations of the open tab, in its order.
	OpenTab func() []string
	// Resolve puts an address in the place of a server's name, the way a
	// connection looks it up.
	Resolve func(*link.Node) error
	// Ping is a server's delay in ms, -1 for one that does not answer. PingWidth
	// is how many to ping at once.
	Ping      func(ctx context.Context, n *link.Node) int64
	PingWidth func() int
	// TestsRunning is whether a test of a whole list runs.
	TestsRunning func() bool

	// DirectDNS is the "TUN Direct DNS" setting, IPv6 the IPv6 one.
	DirectDNS func() string
	IPv6      func() string
	// ChannelClient fetches the sets' channel, through the VPN while one is up.
	ChannelClient func(timeout time.Duration) *http.Client

	Version    string        // the program's
	DataDir    func() string // where a portable Vair keeps the engine's files
	SingboxBin func() string
)

// SessionState is what the bypass looks at in a VPN connection.
type SessionState struct {
	Up     bool // connected
	Coming bool // connecting
	TUN    bool // in tun mode, not in proxy mode
}
