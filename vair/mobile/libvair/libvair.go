// Package libvair is Vair for phones: one library with xray and sing-box in it,
// driven by the app. gomobile makes the bindings from this package, so what is
// exported here takes and returns only what gomobile can carry: strings, numbers
// and one interface. What it does is in internal/client.
//
// The servers, the subscriptions and the configurations are the desktop
// program's own (internal/link, internal/subscription, internal/enginecfg). What
// differs is how the engines run: a phone app starts no other programs, so both
// are in this process, and nothing listens on 127.0.0.1, where every other app
// could reach it.
package libvair

import (
	"encoding/json"
	"strings"

	"vair/mobile/internal/check"
	"vair/mobile/internal/client"
	"vair/mobile/internal/engine"
	"vair/mobile/internal/form"
	"vair/mobile/internal/keeper"
	"vair/mobile/internal/lists"
	"vair/mobile/internal/phone"
	"vair/mobile/internal/settings"
	"vair/mobile/internal/transfer"
)

// Platform is what the library asks of the app. It is called from threads of the
// library's own.
type Platform interface {
	// Protect keeps a socket out of the tunnel (VpnService.protect). True as
	// well when there is no tunnel to keep it out of.
	Protect(fd int32) bool
	// OpenTun puts the tunnel up as described (phone.Tun, in JSON) and returns
	// its file descriptor. The app keeps the descriptor, and gives the same one
	// when it is asked for the same tunnel again: while it is open the phone's
	// traffic goes nowhere but into the tunnel, whether or not an engine is
	// there to carry it.
	OpenTun(spec string) (int32, error)
	// Networks are the networks the phone has now, without the tunnel
	// ([]phone.Info, in JSON).
	Networks() (string, error)
	// LocalAddresses are the phone's own IPv4 addresses in the networks where
	// other devices can reach it, a list in JSON: the Wi-Fi it is on and the one
	// it makes, but not a mobile operator's.
	LocalAddresses() (string, error)
	// Owner is the number (UID) of the app that has a connection ("tcp" or
	// "udp") between two addresses with their ports, or -1. It is asked only for
	// a user who looks at the connections.
	Owner(network, from, to string) int32
	// State tells how the connection goes: one of the states below, what the
	// server is called ("" when none is picked yet), its round trip in
	// milliseconds (0 for not measured), and what is wrong, in English, when
	// there is more to say than the state.
	State(state, server string, ms int64, detail string)
	// Changed says that the lists are not what they were.
	Changed()
	// Log receives a line of the log.
	Log(level, line string)
}

// The states of a connection. In all of them the tunnel holds the phone's
// traffic, unless the app could not put it up.
const (
	StateConnecting = keeper.Connecting
	StateConnected  = keeper.Connected // the server has answered
	StateSilent     = keeper.Silent    // it does not; another try follows
	StateFailed     = keeper.Failed    // there is no connection for another reason; another try follows
	StateOffline    = keeper.Offline   // the phone has no network; the next one starts a try
)

// Own is the ID of the list of the servers added one by one.
const Own = lists.Own

// VairList is the address of the project's own list of free servers.
const VairList = client.VairList

// Engines names the engines inside.
func Engines() string { return engine.Version() }

// Vair is the one of the app's process.
type Vair struct{ c *client.Client }

// Open reads the lists kept in a folder, which must be the app's own and not go
// into a backup. version is the app's. What a crash of the library says is kept
// there too.
func Open(dir, version string, p Platform) (*Vair, error) {
	c, err := client.Open(dir, version, p)
	if err != nil {
		return nil, err
	}
	return &Vair{c}, nil
}

// Connect keeps the phone connected to what is chosen until Disconnect. It
// returns at once.
func (v *Vair) Connect() { v.c.Connect() }

// Disconnect returns when nothing of the connection is left. The tunnel is the
// app's to close.
func (v *Vair) Disconnect() { v.c.Disconnect() }

// NetworkChanged tells which network the phone is on: a number of the network's
// own, which another Wi-Fi on the same interface does not share, and the name
// and the index of its interface. An index of -1 is no network. It is to be told
// without a connection too.
func (v *Vair) NetworkChanged(id int64, name string, index int32) {
	v.c.NetworkChanged(phone.Network{ID: id, Name: name, Index: int(index)})
}

// Wake says that the user has taken the phone: a server not heard from for a
// while is asked whether it is still there, and a try that was put off is made.
func (v *Vair) Wake() { v.c.Wake() }

// Settings and Set are the settings (settings.Settings, in JSON). A connection
// there is goes on by those it began with.
func (v *Vair) Settings() string         { return v.c.Settings() }
func (v *Vair) Set(changed string) error { return v.c.Set(changed) }

// CheckSite, CheckTunnelDNS and CheckDirectDNS say what is wrong with what the
// user has typed, or return it as the settings are to have it.
func CheckSite(line string) (string, error)      { return settings.Check(line) }
func CheckDirectDNS(line string) (string, error) { return settings.DirectDNS(line) }
func CheckTunnelDNS(line string) (string, error) { return line, settings.TunnelDNS(line) }

// Connection is how the connection stands, and AskExit has it know the address
// the sites see (client/connection.go).
func (v *Vair) Connection() string { return v.c.Connection() }
func (v *Vair) AskExit() error     { return v.c.AskExit() }

// CheckLeaks looks for what gets out of the phone around the VPN, and Connection has
// what it has found (client/leaks.go). It takes some seconds. blocked says that the
// system itself refuses connections without the VPN.
func (v *Vair) CheckLeaks(blocked bool) error { return v.c.CheckLeaks(blocked) }

// Connections are the ones the apps and the other devices have, and Sharing is
// where another device finds the phone's proxy (client/around.go). The ended
// connections are among them for as long as they are watched, and are nowhere
// afterwards.
func (v *Vair) Connections() string      { return v.c.Connections() }
func (v *Vair) WatchConnections(on bool) { v.c.WatchConnections(on) }
func (v *Vair) Sharing() string          { return v.c.Sharing() }

// Report describes the connection and its settings for a report of a fault, and
// Nameless takes the names and the addresses out of a text for it.
func (v *Vair) Report() string    { return v.c.Report() }
func Nameless(text string) string { return phone.Nameless(text) }

// Lists, Servers, Chosen and Ready are what the window shows (client/view.go).
func (v *Vair) Lists() string              { return v.c.Lists() }
func (v *Vair) Servers(list string) string { return v.c.Servers(list) }
func (v *Vair) Chosen() string             { return v.c.Chosen() }
func (v *Vair) Ready() bool                { return v.c.Ready() }

// Order is the order the servers of a list are shown in, and Sort chooses another
// one (client/order.go).
func (v *Vair) Order() string        { return v.c.Order() }
func (v *Vair) Sort(by string) error { return v.c.Sort(by) }

// Pack seals the lists and the settings with a password into a file for another
// phone, Unpack says what is in such a file, and Take takes the lists out of it,
// the settings, or both (client/transfer.go). Password makes up a password, and
// CheckFile says what is wrong with a file that no password would open.
func (v *Vair) Pack(password string) ([]byte, error) { return v.c.Pack(password) }
func (v *Vair) Unpack(file []byte, password string) (string, error) {
	return v.c.Unpack(file, password)
}
func (v *Vair) Take(file []byte, password string, lists, settings bool) error {
	return v.c.Take(file, password, lists, settings)
}
func Password() string            { return transfer.Password() }
func CheckFile(file []byte) error { return transfer.Check(file) }

// ShortestPassword is in characters, and LargestFile in bytes.
const (
	ShortestPassword = transfer.Shortest
	LargestFile      = transfer.Most
)

// Link and Address are a server's link and the address of a subscription's source,
// to be copied.
func (v *Vair) Link(list, key string) string           { return v.c.Link(list, key) }
func (v *Vair) Address(list string, source int) string { return v.c.Address(list, source) }

// Form is a server as the user edits it: link.ConfigForm, in JSON. FormFields says
// which fields it has with what is in it now, and what is wrong with that
// (form.Shape): it is asked again after every change. Edit puts the server of the
// form in the place of the old one and says in which list it is: a changed server
// of a subscription is added to the user's own one.
func (v *Vair) Form(list, key string) (string, error)         { return v.c.Form(list, key) }
func (v *Vair) Edit(list, key, filled string) (string, error) { return v.c.Edit(list, key, filled) }
func FormFields(filled string) (string, error)                { return form.Fields(filled) }

// Add takes the servers and the subscriptions out of a text and says how many
// there were (client.Added, in JSON).
func (v *Vair) Add(text string) (string, error) {
	added, err := v.c.Add(text)
	if err != nil {
		return "", err
	}
	out, err := json.Marshal(added)
	return string(out), err
}

// Choose makes a server the one to be connected to; with no key, the fastest one
// of the list.
func (v *Vair) Choose(list, key string) error { return v.c.Choose(list, key) }

// SwitchServer has Auto go over to another server, the best of the others
// (client/auto.go). It returns when one has answered, or with why there is none.
func (v *Vair) SwitchServer() error { return v.c.SwitchServer() }

// Tab is a list with its settings (client/tab.go), which the rest of these change.
// Rename gives it a name, and with an empty one its own back. AddSource takes
// addresses, one a line. SetRefresh says whether the list is loaded anew by itself,
// how often (0 is as often as its sources say) and what is measured afterwards
// ("delay", "speed" or nothing). Exclude leaves out the servers that the rules are
// about, one a line, as internal/exclude has them.
func (v *Vair) Tab(list string) string                     { return v.c.Tab(list) }
func (v *Vair) Rename(list, name string) error             { return v.c.Rename(list, name) }
func (v *Vair) AddSource(list, addresses string) error     { return v.c.AddSource(list, addresses) }
func (v *Vair) RemoveSource(list string, source int) error { return v.c.RemoveSource(list, source) }
func (v *Vair) SwitchSource(list string, source int, on bool) error {
	return v.c.SwitchSource(list, source, on)
}
func (v *Vair) SetRefresh(list string, on bool, minutes int, test string) error {
	return v.c.SetRefresh(list, lists.Refresh{Off: !on, Minutes: minutes, Test: test})
}
func (v *Vair) Exclude(list string, on bool, rules string) error {
	return v.c.Exclude(list, lists.Exclusions{Off: !on, Rules: strings.Split(rules, "\n")})
}

// Remove removes a subscription; the user's own list is only emptied.
func (v *Vair) Remove(list string) error { return v.c.Remove(list) }

// RemoveServer removes a server of the user's own list.
func (v *Vair) RemoveServer(key string) error { return v.c.RemoveServer(key) }

// RemoveDead removes the servers of a list that have not answered, and Star marks
// one, or takes the mark away.
func (v *Vair) RemoveDead(list string) error         { return v.c.RemoveDead(list) }
func (v *Vair) Star(list, key string, on bool) error { return v.c.Star(list, key, on) }

// Refresh loads a subscription. Check finds out how long the servers of a list
// take to answer, or the one with the key, and what else is wanted. Both return at
// once.
func (v *Vair) Refresh(list string) { v.c.Refresh(list) }
func (v *Vair) Check(list, key string, speed, exit, services bool) {
	v.c.Check(list, key, client.Wanted{Speed: speed, Exit: exit, Services: services})
}
func (v *Vair) StopTest(list string) { v.c.StopTest(list) }

// Services are the names of the services a check asks, one a line.
func Services() string { return strings.Join(check.Services(), "\n") }
