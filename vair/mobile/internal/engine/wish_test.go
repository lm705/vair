package engine

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"

	"vair/internal/enginecfg"
	"vair/mobile/internal/rules"
	"vair/mobile/internal/server"
	"vair/mobile/internal/settings"
)

// wishes are the modes with every other setting there is.
func wishes(t *testing.T) (out []Wish) {
	dir := t.TempDir()
	for _, mode := range []string{settings.Everything, settings.Countries, settings.BlockedInRU, settings.BlockedInCN, settings.Selected} {
		for i, ipv6 := range []string{enginecfg.IPv6Blocked, enginecfg.IPv6Tunnel, enginecfg.IPv6Direct} {
			for j, closed := range []bool{false, true} {
				w := Wish{Lists: dir, Settings: settings.Settings{
					Mode: mode, Countries: settings.Known, IPv6: ipv6, CloseLAN: closed,
					Block:  []string{"blocked.example", "198.51.100.7"},
					Direct: []string{"direct.example", "full:one.example", "198.51.100.8", "2001:db8::8", "regexp:^d[0-9]+\\.example$"},
					Proxy:  []string{"proxy.example", "198.51.100.0/24"},
					Apps:   []string{"com.example.bank"}, Chosen: []string{"com.example.chat"}, OnlyChosen: (i+j)%2 == 1,
					// By turns, so that either meets every other setting.
					TunnelDNS: []string{settings.AutoDNS, "https://dns.example/dns-query"}[(i+j)%2],
					Mux:       []int{0, 8}[(i+j)%2], Fingerprint: []string{"", "firefox"}[(i+j)%2],
					Share: settings.Share{On: (i+j)%2 == 1, Pass: "secret"},
				}.Full()}
				if err := rules.Prepare(dir, w.Settings); err != nil {
					t.Skip("built without the lists: run lists.sh: ", err)
				}
				out = append(out, w)
			}
		}
	}
	return out
}

func (w Wish) String() string {
	return fmt.Sprintf("%s, IPv6 %s, closed %v, DNS %s", w.Mode, w.IPv6, w.CloseLAN, w.TunnelDNS)
}

// The engines take every configuration the settings can make, and ask for the
// tunnel that is there.
func TestTheEnginesTakeTheSettings(t *testing.T) {
	for _, w := range wishes(t) {
		for _, link := range []string{"ss", "hysteria2"} {
			p, app := testPhone(t)
			n, err := server.Parse(links[link])
			if err != nil {
				t.Fatal(err)
			}
			_, err = Start(p, n, w, NewNames())
			if err == nil || !strings.Contains(err.Error(), "no tunnel in a test") {
				t.Errorf("%v: stopped before the tunnel: %v", w, err)
			}
			held, _ := json.Marshal(w.Tunnel())
			if len(app.Tuns) != 1 || app.Tuns[0] != string(held) {
				t.Errorf("%v: %s asked for, %s held", w, app.Tuns, held)
			}
			if past := strings.Contains(string(held), `"pastIpv6":true`); past != !strings.Contains(string(held), "::/0") || past != (w.IPv6 == enginecfg.IPv6Direct) {
				t.Errorf("%v: %s", w, held)
			}
			if out, in := strings.Contains(string(held), `"apps":["com.example.bank"]`), strings.Contains(string(held), `"only":["com.example.chat"]`); out == w.OnlyChosen || in != w.OnlyChosen {
				t.Errorf("%v: the apps: %s", w, held)
			}
		}
	}
}

// What a setting refuses is refused ahead of everything that opens directly, and
// a name is asked around the VPN only for what goes around it.
func TestWhatGoesAroundIsWhatWasSet(t *testing.T) {
	for _, w := range wishes(t) {
		n, err := server.Parse(links["ss"])
		if err != nil {
			t.Fatal(err)
		}
		boxText, _, err := configs(n, w, true)
		if err != nil {
			t.Fatal(err)
		}
		var c struct {
			Route struct {
				Rules    []map[string]any
				Final    string
				Resolver struct{ Strategy string } `json:"default_domain_resolver"`
			}
			DNS struct {
				Servers []map[string]any
				Rules   []map[string]any
				Final   string
			}
		}
		if err := json.Unmarshal(boxText, &c); err != nil {
			t.Fatal(err)
		}
		if direct := w.MostlyDirect(); (c.Route.Final == "direct") != direct || (c.DNS.Final == "dns-direct") != direct {
			t.Errorf("%v: final %s, names %s", w, c.Route.Final, c.DNS.Final)
		}

		refusesV6, refusesLAN, listed := -1, -1, -1
		for i, r := range c.Route.Rules {
			switch {
			case r["ip_version"] == 6. && r["action"] == "reject" && refusesV6 < 0:
				refusesV6 = i
			case r["ip_is_private"] == true && r["action"] == "reject":
				refusesLAN = i
			case r["ip_is_private"] == true && r["outbound"] == "direct":
				if w.CloseLAN && refusesLAN < 0 {
					t.Errorf("%v: the local network is open", w)
				}
			case r["outbound"] == "direct" && listed < 0:
				listed = i
			}
		}
		if listed < 0 {
			t.Fatalf("%v: nothing of the user's opens directly", w)
		}
		if blocked := w.IPv6 == enginecfg.IPv6Blocked; blocked && (refusesV6 < 0 || refusesV6 > listed) {
			t.Errorf("%v: IPv6 refused at %d, opened directly at %d", w, refusesV6, listed)
		} else if blocked && c.Route.Resolver.Strategy != "ipv4_only" {
			t.Errorf("%v: names are resolved to IPv6", w)
		}
		if w.CloseLAN && (refusesLAN < 0 || refusesLAN > listed) {
			t.Errorf("%v: the local network refused at %d, opened directly at %d", w, refusesLAN, listed)
		}

		// A server that was chosen is asked for the names, and no placeholder answers instead.
		chosen := w.TunnelDNS != settings.AutoDNS
		for _, s := range c.DNS.Servers {
			if s["type"] == "fakeip" && chosen {
				t.Errorf("%v: placeholders", w)
			}
			if want := map[bool]string{false: "1.1.1.1", true: "dns.example"}[chosen]; s["tag"] == "dns-remote" && (s["server"] != want || s["detour"] != "proxy") {
				t.Errorf("%v: the names go to %v", w, s)
			}
		}
		for _, r := range c.DNS.Rules {
			if w.CloseLAN && r["server"] == "dns-local" {
				t.Errorf("%v: a local name is asked: %v", w, r)
			}
			names, _ := r["domain_suffix"].([]any)
			if slices.Contains(names, any("wpad")) && r["server"] != c.DNS.Final {
				t.Errorf("%v: %v", w, r)
			}
			if r["server"] == "dns-direct" && w.Mode == settings.Everything && !strings.Contains(fmt.Sprint(r), "direct.example") &&
				!strings.Contains(fmt.Sprint(r), "one.example") && !strings.Contains(fmt.Sprint(r), "d[0-9]") {
				t.Errorf("%v: a name asked around the VPN: %v", w, r)
			}
		}
	}
}
