package sysproxy

import (
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

// wininetProxy drives the WinINET setting under
// HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings, which is
// what Windows itself, Edge, Chrome and most applications read.
type wininetProxy struct{}

func platform() backend { return wininetProxy{} }

func (wininetProxy) name() string { return "wininet" }

// available — the registry is always there.
func (wininetProxy) available() bool { return true }

const wininetKey = `Software\Microsoft\Windows\CurrentVersion\Internet Settings`

func (wininetProxy) read() snapshot {
	snap := readWininet()
	if cur, err := queryPerConn(lan); err == nil {
		snap["flags"] = strconv.FormatUint(uint64(cur.flags), 10)
		snap["pac"] = cur.pac
		snap["pcserver"] = cur.server
		snap["pcbypass"] = cur.bypass
	}
	for _, name := range rasEntries() {
		if cur, err := queryPerConn(name); err == nil {
			data, _ := json.Marshal(savedConn{cur.flags, cur.server, cur.bypass, cur.pac})
			snap[connKey+name] = string(data)
		}
	}
	return snap
}

// savedConn is a dial-up, PPPoE or VPN connection's setting in a snapshot.
type savedConn struct {
	Flags  uint32 `json:"flags"`
	Server string `json:"server,omitempty"`
	Bypass string `json:"bypass,omitempty"`
	PAC    string `json:"pac,omitempty"`
}

func (wininetProxy) set(host string, port int, sites []string) error {
	addr := fmt.Sprintf("%s:%d", host, port)
	// WinINET wants one semicolon-separated string, and <local> — the token for
	// "any name without a dot" — has no equivalent in the neutral list.
	over := strings.Join(bypassWin(sites), ";") + ";<local>"

	// Through the per-connection options, not only the three registry values:
	// automatic configuration comes before a manual proxy in WinINET. A PAC
	// script (AutoConfigURL) or "Automatically detect settings" (WPAD — on by
	// default in Windows) that is in force overrides the address written here,
	// and programs that follow the system setting went around Vair while it
	// said "connected": a PAC answering DIRECT sent a request straight out in a
	// test, and a network that serves WPAD — a company's, a public Wi-Fi, or
	// someone on it — does the same with a proxy of its choosing. For the
	// session both are switched off; what they were is in the snapshot, and
	// revert puts them back.
	//
	// The LAN is written last: Windows copies what was written last, of whatever
	// connection, into the three values, and many programs read only those.
	ours := perConnSettings{flags: proxyTypeDirect | proxyTypeProxy, server: addr, bypass: over}
	connErr := setConnections(ours)
	if err := setPerConn(lan, ours); err == nil {
		notifyWininet()
		return connErr
	}
	// The API refused: the registry values are what is left.
	k, err := registry.OpenKey(registry.CURRENT_USER, wininetKey, registry.SET_VALUE)
	if err != nil {
		return fmt.Errorf("open Internet Settings: %w", err)
	}
	defer k.Close()
	if err := k.SetDWordValue("ProxyEnable", 1); err != nil {
		return fmt.Errorf("ProxyEnable: %w", err)
	}
	if err := k.SetStringValue("ProxyServer", addr); err != nil {
		return fmt.Errorf("ProxyServer: %w", err)
	}
	if err := k.SetStringValue("ProxyOverride", over); err != nil {
		return fmt.Errorf("ProxyOverride: %w", err)
	}
	notifyWininet()
	return connErr
}

// setConnections gives the dial-up, PPPoE and VPN connections the same setting
// (see ras_windows.go) — those not connected too, since one can be connected at
// any moment. One that is connected and does not take it is an error: what
// programs send goes by it.
func setConnections(s perConnSettings) error {
	active := rasActive()
	var errs []error
	for _, name := range rasEntries() {
		// One that cannot be read is not in the snapshot, and could not be put
		// back.
		_, err := queryPerConn(name)
		if err == nil {
			err = setPerConn(name, s)
		}
		if err != nil && slices.Contains(active, name) {
			errs = append(errs, fmt.Errorf("the connection %q: %w", name, err))
		}
	}
	return errors.Join(errs...)
}

// revertConnections puts back what they had.
func revertConnections(snap snapshot) error {
	var errs []error
	for _, name := range rasEntries() {
		var was savedConn
		if json.Unmarshal([]byte(snap[connKey+name]), &was) != nil {
			continue // made since, and never touched
		}
		if err := setPerConn(name, perConnSettings{was.Flags, was.Server, was.Bypass, was.PAC}); err != nil {
			errs = append(errs, fmt.Errorf("the connection %q: %w", name, err))
		}
	}
	return errors.Join(errs...)
}

// revert restores what read found, rather than merely switching the proxy off.
//
// Switching it off was the old behaviour and it quietly cost users their own
// configuration: someone on a corporate proxy who ran Vair once came back to a
// machine with the proxy disabled and no reason to connect that to a VPN client
// they had disconnected. The snapshot comes from the lock file, so this holds
// after a crash too, when nothing is left in memory.
func (wininetProxy) revert(snap snapshot) error {
	// A snapshot taken through the per-connection options is put back the same
	// way: automatic detection and the PAC script included.
	if f, ok := snap["flags"]; ok {
		if flags, err := strconv.ParseUint(f, 10, 32); err == nil {
			connErr := revertConnections(snap) // the LAN last, as in set
			err := setPerConn(lan, perConnSettings{flags: uint32(flags), server: snap["pcserver"], bypass: snap["pcbypass"], pac: snap["pac"]})
			if err == nil {
				notifyWininet()
				return connErr
			}
		}
	}
	k, err := registry.OpenKey(registry.CURRENT_USER, wininetKey, registry.SET_VALUE)
	if err != nil {
		return fmt.Errorf("open Internet Settings: %w", err)
	}
	defer k.Close()
	defer notifyWininet()

	// No snapshot — an old lock file, from before this field existed. Off is the
	// only safe reading: we know we enabled it, and nothing else.
	if len(snap) == 0 {
		return k.SetDWordValue("ProxyEnable", 0)
	}
	enable := uint32(0)
	if snap["enable"] == "1" {
		enable = 1
	}
	if err := k.SetDWordValue("ProxyEnable", enable); err != nil {
		return fmt.Errorf("ProxyEnable: %w", err)
	}
	// An empty entry means the value did not exist before, so delete it instead
	// of writing "": a ProxyServer of "" is not the same state as no ProxyServer.
	for name, v := range map[string]string{"ProxyServer": snap["server"], "ProxyOverride": snap["override"]} {
		if v == "" {
			k.DeleteValue(name) //nolint:errcheck
			continue
		}
		k.SetStringValue(name, v) //nolint:errcheck
	}
	return nil
}

// pointsAt reads the two values that decide it: the switch and the address.
func (wininetProxy) pointsAt(host string, port int) (bool, error) {
	// The per-connection view first: it is what WinINET acts on, and it says
	// whether a PAC script or automatic detection has been switched back on —
	// either takes the traffic away from the address while the registry values
	// alone still read as ours.
	addr := fmt.Sprintf("%s:%d", host, port)
	if cur, err := queryPerConn(lan); err == nil {
		if !cur.at(addr) {
			return false, nil
		}
		// And the connection that is up in its place, if one is.
		for _, name := range rasActive() {
			if cur, err := queryPerConn(name); err == nil && !cur.at(addr) {
				return false, nil
			}
		}
		return true, nil
	}
	snap := readWininet()
	if snap["enable"] != "1" {
		return false, nil
	}
	// ProxyServer is either "host:port" or a per-protocol list
	// ("http=h:p;https=h:p"); ours is always the plain form, so a substring
	// match is both sufficient and tolerant of a list somebody else wrote.
	return strings.Contains(snap["server"], addr), nil
}

// at says whether these settings send programs to addr, and nothing comes
// before it.
func (s perConnSettings) at(addr string) bool {
	return s.flags&proxyTypeProxy != 0 && s.flags&(proxyTypeAutoProxyURL|proxyTypeAutoDetect) == 0 &&
		strings.Contains(s.server, addr)
}

// readWininet captures the three registry values. Read through the registry API
// rather than by parsing `reg query` output, which is localised and would have
// to be scraped.
func readWininet() snapshot {
	snap := snapshot{"enable": "0"}
	k, err := registry.OpenKey(registry.CURRENT_USER, wininetKey, registry.QUERY_VALUE)
	if err != nil {
		return snap
	}
	defer k.Close()
	if v, _, err := k.GetIntegerValue("ProxyEnable"); err == nil && v != 0 {
		snap["enable"] = "1"
	}
	if v, _, err := k.GetStringValue("ProxyServer"); err == nil {
		snap["server"] = v
	}
	if v, _, err := k.GetStringValue("ProxyOverride"); err == nil {
		snap["override"] = v
	}
	return snap
}

// notifyWininet tells the machine that the proxy settings changed.
//
// This used to run "rundll32 inetcpl.cpl,ClearMyTracksByProcess 8" under a
// comment claiming it broadcast WM_SETTINGCHANGE. It does not: that command
// deletes the user's temporary internet files — neither a notification nor
// ours to do. Programs picked the change up whenever they next happened to
// re-read the registry.
//
// The documented mechanism is two option calls with a null handle: the first
// says the settings changed, the second makes WinINET re-read them. Chromium
// watches the registry keys itself and was already covered by the write; this
// is for everything that goes through WinINET, our own WebView2 window
// included.
func notifyWininet() {
	const (
		optionSettingsChanged = 39
		optionRefresh         = 37
	)
	for _, opt := range []uintptr{optionSettingsChanged, optionRefresh} {
		procInternetSetOptionW.Call(0, opt, 0, 0) //nolint:errcheck
	}
}

var procInternetSetOptionW = windows.NewLazySystemDLL("wininet.dll").NewProc("InternetSetOptionW")
