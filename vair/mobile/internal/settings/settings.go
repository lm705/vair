// Package settings is what the user has set about the connection: what goes
// through the VPN, who is asked for names, and what becomes of IPv6 and the
// local network. How the app looks is the app's own.
package settings

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"vair/internal/enginecfg"
	"vair/internal/osutil"
)

// The routing modes, as the desktop program calls them.
const (
	Everything  = "proxy_all"
	Countries   = "bypass_countries"
	BlockedInRU = "only_blocked"
	BlockedInCN = "only_blocked_cn"
	Selected    = "only_selected"
)

// NetworkDNS is the DirectDNS that means the resolver of the network the phone
// is on.
const NetworkDNS = enginecfg.DirectDNSSystem

// AutoDNS is the TunnelDNS that leaves the names to the VPN server: an app is
// given a placeholder for an address, and the server is sent the name. What it
// cannot look up is asked of enginecfg.DefaultRemoteDNS, through it. With a
// server chosen every name is asked of that one, or the choice would be idle.
const AutoDNS = "auto"

// Settings are all of them. The zero value of each but the lists stands for its
// default, so that a file of an older Vair has the defaults of a newer one.
type Settings struct {
	Mode      string   `json:"mode,omitempty"`
	Countries []string `json:"countries,omitempty"` // whose sites open directly, in the mode Countries

	// The user's own sites, ahead of what the mode says. A site on two of the
	// lists is blocked, or goes directly: they are checked in this order.
	Block  []string `json:"block,omitempty"`
	Direct []string `json:"direct,omitempty"`
	Proxy  []string `json:"proxy,omitempty"`

	// Which apps Android takes into the tunnel: all but the packages of Apps, or with
	// OnlyChosen the ones of Chosen alone. Each way has its own list, and the other's
	// stays for when the user goes back. See Outside and Inside.
	Apps       []string `json:"apps,omitempty"`
	OnlyChosen bool     `json:"onlyChosen,omitempty"`
	Chosen     []string `json:"chosen,omitempty"`

	TunnelDNS string `json:"tunnelDns,omitempty"` // for the names of what goes through the VPN, asked through it
	DirectDNS string `json:"directDns,omitempty"` // for the names Vair needs around the VPN

	IPv6     string `json:"ipv6,omitempty"`
	CloseLAN bool   `json:"closeLan,omitempty"`

	Fingerprint string `json:"fingerprint,omitempty"` // the browser whose handshake is copied when a link names none
	Mux         int    `json:"mux,omitempty"`         // how many connections share one to the server, 0 for none

	Auto  Auto  `json:"auto,omitzero"`
	Share Share `json:"share,omitzero"`
}

// Auto is how Auto picks a server. It is no part of a connection: a change of it
// counts from the next pick on.
type Auto struct {
	Lists   []string `json:"lists,omitempty"`   // the ones it takes for one; none is each by itself
	BySpeed bool     `json:"bySpeed,omitempty"` // of those that answer it takes the one that was the fastest to download through
	Slow    int      `json:"slow,omitempty"`    // a server slower than this many milliseconds is changed for a faster one; 0 is never
}

// Share lets the other devices of the network the phone is on use its VPN
// (engine/share.go).
type Share struct {
	On   bool   `json:"on,omitempty"`
	Port int    `json:"port,omitempty"`
	Open bool   `json:"open,omitempty"` // to anybody, without the password
	Pass string `json:"pass,omitempty"` // made up when it is first needed
}

// ShareUser is the name that goes with the password.
const ShareUser = "vair"

// Fingerprints are the browsers a handshake can be copied from, and the two that
// are nobody's: one of the browsers by chance, and one made up.
var Fingerprints = []string{"chrome", "firefox", "safari", "ios", "android", "edge", "360", "qq", "random", "randomized"}

var modes = []string{Everything, Countries, BlockedInRU, BlockedInCN, Selected}

// Known are the countries whose sites Vair can tell.
var Known = []string{"ru", "cn", "ir", "kz"}

const (
	DefaultDirectDNS = "https://9.9.9.9/dns-query"
	DefaultSharePort = 2080
)

// Full is the settings with the defaults in their places, and without what
// cannot be used.
func (s Settings) Full() Settings {
	if !slices.Contains(modes, s.Mode) {
		s.Mode = Everything
	}
	s.Countries = slices.DeleteFunc(slices.Clone(s.Countries), func(c string) bool { return !slices.Contains(Known, c) })
	if TunnelDNS(s.TunnelDNS) != nil {
		s.TunnelDNS = AutoDNS
	}
	if d, err := DirectDNS(s.DirectDNS); err == nil {
		s.DirectDNS = d
	} else {
		s.DirectDNS = DefaultDirectDNS
	}
	switch s.IPv6 {
	case enginecfg.IPv6Tunnel, enginecfg.IPv6Direct:
	default:
		s.IPv6 = enginecfg.IPv6Blocked
	}
	if !slices.Contains(Fingerprints, s.Fingerprint) {
		s.Fingerprint = Fingerprints[0]
	}
	s.Mux = min(max(s.Mux, 0), enginecfg.MaxMuxConcurrency)
	s.Auto.Slow = max(s.Auto.Slow, 0)
	if s.Share.Port < 1024 || s.Share.Port > 65535 { // the lower ones are not an app's to open
		s.Share.Port = DefaultSharePort
	}
	return s
}

// Inside are the only apps whose traffic goes into the tunnel; none is all of them,
// as it is while the user has not chosen any.
func (s Settings) Inside() []string {
	if !s.OnlyChosen {
		return nil
	}
	return s.Chosen
}

// Outside are the apps that are kept out of it.
func (s Settings) Outside() []string {
	if s.OnlyChosen {
		return nil
	}
	return s.Apps
}

// MostlyDirect says whether what no list names goes around the VPN.
func (s Settings) MostlyDirect() bool {
	return s.Mode == BlockedInRU || s.Mode == BlockedInCN || s.Mode == Selected
}

var (
	errDNS       = errors.New("not the address of a DNS server")
	errDNSDirect = errors.New("not an IP address, nor an https address with one")
)

// TunnelDNS says what is wrong with a server for the names behind the VPN: an
// address or a name, or either with the way it is asked.
func TunnelDNS(v string) error {
	if _, ok := enginecfg.ParseDNSServer(v); !ok {
		return errDNS
	}
	return nil
}

// DirectDNS reads a server for the names around the VPN. It is asked over HTTPS
// alone, and by its address: a name would have to be looked up first.
func DirectDNS(v string) (string, error) {
	if v = strings.TrimSpace(v); v == NetworkDNS {
		return v, nil
	}
	d, ok := enginecfg.ParseDNSServer(v)
	if ok && d.Type == "udp" && d.Port == 0 {
		d.Type, d.Path = "https", "/dns-query"
	}
	if !ok || d.Type != "https" || !isAddress(d.Host) {
		return "", errDNSDirect
	}
	at := d.Host
	if strings.Contains(at, ":") {
		at = "[" + at + "]"
	}
	if d.Port != 0 {
		at += fmt.Sprintf(":%d", d.Port)
	}
	return "https://" + at + d.Path, nil
}

// Check reads a line for one of the lists of sites, and returns it as it is to
// be kept.
func Check(line string) (string, error) {
	for _, c := range enginecfg.CheckRules("", []string{line}) {
		switch {
		case c.Error == "regexp":
			return "", errors.New("not a regular expression")
		case c.Error == "port" || c.Error == "protocol":
			return "", errors.New("not a " + c.Error)
		case c.Error != "":
			return "", errors.New("not a site or an address")
		}
		// These are xray's, and the routing is sing-box's.
		if kind, _, _ := strings.Cut(c.Value, ":"); kind == "geosite" || kind == "geoip" || strings.HasPrefix(kind, "ext") {
			return "", errors.New("a category does not work on a phone")
		}
		return c.Value, nil
	}
	return "", errors.New("not a site or an address")
}

// Brought is the settings out of a file from another phone as they are taken here:
// without the sites this Vair cannot tell, and with nothing opened to the devices
// around, for those are others here.
func (s Settings) Brought() Settings {
	for _, l := range []*[]string{&s.Block, &s.Direct, &s.Proxy} {
		var known []string
		for _, line := range *l {
			if site, err := Check(line); err == nil && !slices.Contains(known, site) {
				known = append(known, site)
			}
		}
		*l = known
	}
	s.Share.On = false
	return s.Full()
}

const file = "settings.json"

// Load reads the settings kept in a folder. A file that cannot be read is put
// aside and said in the error; the defaults stand in for it.
func Load(dir string) (Settings, error) {
	var s Settings
	path := filepath.Join(dir, file)
	data, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return s, nil
	}
	if err == nil {
		if err = json.Unmarshal(data, &s); err == nil {
			return s, nil
		}
		_ = os.Rename(path, path+".broken")
	}
	return Settings{}, fmt.Errorf("%s: %w", file, err)
}

// Save writes them to a folder.
func (s Settings) Save(dir string) error {
	data, err := json.Marshal(s)
	if err != nil {
		return err
	}
	return osutil.WriteFileDurable(filepath.Join(dir, file), data, 0o600)
}

func isAddress(host string) bool {
	_, err := netip.ParseAddr(host)
	return err == nil
}
