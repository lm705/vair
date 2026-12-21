// Command port-igareck brings a chosen set of Igareck AntiDPI's strategies
// (github.com/igareck/anti-dpi-for-russia, GPL-3.0, © Igor Krauch) into Vair's
// DPI bundle as strategies for the VPN servers' bypass.
//
// Igareck's program runs one strategy on every TLS handshake of the machine, to
// bring public VPN configurations back to life; Vair runs the same kind of
// strategy on the handshake of the VPN servers it dials (helper/zapret/vpn.go).
// The strategies are zapret2's own functions, so they carry over as they are,
// with one change: the ones that build a fake handshake with another server
// name in a --lua-init line (public_tls_pattern = tls_mod(fake_default_tls,
// 'sni=…')) take the same name through fake's own tls_mod argument instead —
// a bundle may not run Lua of its own. A strategy that needs anything else from
// that Lua is not taken.
//
// Usage, from dev/ (the checkout is data: it is read, never run):
//
//	go run ./scripts/port-igareck -src <checkout> -rev <commit>
//
// It writes bundle/src/vpn/igareck/*.txt and bundle/src/licenses/igareck.txt,
// and puts the strategies into bundle/src/bundle.json's "vpn" list (replacing
// the "ig-" entries it wrote before). Then bump the bundle version, build and
// sign it as usual.
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	"vair/helper/api"
	"vair/helper/zapret"
	"vair/scripts/internal/bundlespec"
)

// picks are the strategies taken: Golden ones from all five families, with and
// without TCP timestamps (some machines cannot have them on), with the fake
// named as the default template, a foreign site, or the real handshake renamed.
var picks = []int{1, 3, 4, 6, 12, 14, 16, 21, 23, 25, 26, 29, 33, 37}

type catalogue struct {
	CatalogueInfo struct {
		Version string `json:"Version"`
	} `json:"CatalogueInfo"`
	FamilyRows []struct {
		Number int    `json:"Number"`
		Name   string `json:"Name"`
	} `json:"FamilyRows"`
	ProfileRows []row `json:"ProfileRows"`
}

type row struct {
	Number int      `json:"Number"`
	Family int      `json:"Family"`
	Chain  string   `json:"Chain"`
	Args   []string `json:"Args"`
	Init   *string  `json:"Init"`
}

func main() {
	src := flag.String("src", "", "the anti-dpi-for-russia checkout")
	out := flag.String("out", "bundle/src", "bundle source directory to write into")
	rev := flag.String("rev", "", "the commit being ported, for the headers")
	flag.Parse()
	if *src == "" || *rev == "" {
		fmt.Fprintln(os.Stderr, "port-igareck: -src and -rev are required")
		os.Exit(2)
	}
	if err := run(*src, *out, *rev); err != nil {
		fmt.Fprintln(os.Stderr, "port-igareck:", err)
		os.Exit(1)
	}
}

func run(src, out, rev string) error {
	raw, err := os.ReadFile(filepath.Join(src, "linux", "data", "catalogue.json"))
	if err != nil {
		return err
	}
	var c catalogue
	if err := json.Unmarshal(raw, &c); err != nil {
		return fmt.Errorf("catalogue.json: %w", err)
	}
	byNum := map[int]row{}
	for _, r := range c.ProfileRows {
		byNum[r.Number] = r
	}
	dir := filepath.Join(out, "vpn", "igareck")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	var entries []zapret.Preset
	var listed []string
	for _, n := range picks {
		r, ok := byNum[n]
		if !ok {
			return fmt.Errorf("the catalogue has no strategy %d", n)
		}
		args, changes, err := translate(r)
		if err != nil {
			return fmt.Errorf("strategy %d: %w", n, err)
		}
		en, ru := names(r, args)
		var b strings.Builder
		fmt.Fprintf(&b, "# Igareck AntiDPI, strategy %d (Golden): %s.\n", n, r.Chain)
		fmt.Fprintf(&b, "# From the catalogue %s of github.com/igareck/anti-dpi-for-russia at %s.\n", c.CatalogueInfo.Version, rev)
		b.WriteString("# © Igor Krauch, GPL-3.0 — see licenses/igareck.txt.\n")
		if len(changes) > 0 {
			b.WriteString("# Changed for Vair: " + strings.Join(changes, "; ") + ".\n")
		}
		b.WriteString("\n" + strings.Join(args, "\n") + "\n")
		body := []byte(b.String())
		if _, _, err := zapret.ParseVPNStrategy(body, api.VPNProtoTLS); err != nil {
			return fmt.Errorf("strategy %d does not pass the gate: %w", n, err)
		}
		id := fmt.Sprintf("ig-g%02d", n)
		file := "vpn/igareck/" + id + ".txt"
		if err := os.WriteFile(filepath.Join(out, filepath.FromSlash(file)), body, 0o644); err != nil {
			return err
		}
		entries = append(entries, zapret.Preset{ID: id, Name: map[string]string{"en": en, "ru": ru}, File: file, Group: "igareck"})
		listed = append(listed, fmt.Sprintf("  %-8s strategy %d, %s%s", id, n, r.Chain, changed(changes)))
	}
	if err := writeLicense(src, out, rev, c.CatalogueInfo.Version, listed); err != nil {
		return err
	}
	return updateSpec(filepath.Join(out, "bundle.json"), entries)
}

func changed(cs []string) string {
	if len(cs) == 0 {
		return ""
	}
	return " (changed: " + strings.Join(cs, "; ") + ")"
}

var initRE = regexp.MustCompile(`^public_tls_pattern=assert\(tls_mod\(fake_default_tls,'sni=([a-z0-9.-]+)'\),'experimental TLS SNI failed'\)$`)

// translate turns one catalogue row into the strategy's options, and says what
// was changed.
func translate(r row) (args, changes []string, err error) {
	sni := ""
	if r.Init != nil && *r.Init != "" {
		m := initRE.FindStringSubmatch(*r.Init)
		if m == nil {
			return nil, nil, fmt.Errorf("its --lua-init is not one this tool can carry over: %q", *r.Init)
		}
		sni = m[1]
	}
	for _, a := range r.Args {
		name, value, _ := strings.Cut(a, "=")
		switch name {
		case "--payload":
			args = append(args, a)
		case "--lua-desync":
			if strings.Contains(value, "blob=public_tls_pattern") {
				fn, _, _ := strings.Cut(value, ":")
				if fn != "fake" || sni == "" {
					return nil, nil, fmt.Errorf("%s reads the Lua-built pattern, which only fake can name for itself", fn)
				}
				value = strings.Replace(value, "blob=public_tls_pattern", "blob=fake_default_tls:tls_mod=sni="+sni, 1)
				changes = append(changes, "the fake's server name "+sni+" is set by fake's tls_mod instead of a --lua-init line")
			}
			args = append(args, "--lua-desync="+value)
		default:
			return nil, nil, fmt.Errorf("option %s is not one a VPN strategy may carry", name)
		}
	}
	return args, changes, nil
}

var fnRE = regexp.MustCompile(`--lua-desync=([a-z_]+)`)

// names are the strategy's display names: the family, the server names its
// fakes carry and how the fakes are kept from the server.
func names(r row, args []string) (en, ru string) {
	line := strings.Join(args, " ")
	var fns []string
	for _, m := range fnRE.FindAllStringSubmatch(line, -1) {
		fns = append(fns, m[1])
	}
	chain := strings.Join(fns, " + ")
	var detail []string
	if m := regexp.MustCompile(`tls_mod=sni=([a-z0-9.-]+)`).FindStringSubmatch(line); m != nil {
		detail = append(detail, "SNI "+m[1])
	}
	if m := regexp.MustCompile(`hostfakesplit:host=([a-z0-9.-]+)`).FindStringSubmatch(line); m != nil {
		detail = append(detail, m[1])
	}
	if strings.Contains(line, "blob=reasm_data") {
		detail = append(detail, "real ClientHello")
	}
	if strings.Count(line, "midsld") > 2 {
		detail = append(detail, "many cuts")
	}
	var fool []string
	for _, f := range []struct{ arg, label string }{{"tcp_ts=", "TS"}, {"tcp_md5", "MD5"}, {"tcp_seq=", "seq"}} {
		if strings.Contains(line, f.arg) {
			fool = append(fool, f.label)
		}
	}
	en = "Golden " + strconv.Itoa(r.Number) + " · " + chain
	if len(detail) > 0 {
		en += " (" + strings.Join(detail, ", ") + ")"
	}
	if len(fool) > 0 {
		en += " · " + strings.Join(fool, "+")
	}
	ru = strings.NewReplacer("real ClientHello", "реальный ClientHello", "many cuts", "много разрезов").Replace(en)
	return en, ru
}

// writeLicense writes the notice the strategies ship under and the GPL text
// beside it.
func writeLicense(src, out, rev, version string, listed []string) error {
	gpl, err := os.ReadFile(filepath.Join(src, "LICENSE"))
	if err != nil {
		return err
	}
	if !strings.Contains(string(gpl), "GNU GENERAL PUBLIC LICENSE") || !strings.Contains(string(gpl), "Version 3") {
		return fmt.Errorf("the checkout's LICENSE is not the GPL-3.0 this tool expects")
	}
	notice := "The strategies in vpn/igareck/ come from Igareck AntiDPI,\n" +
		"https://github.com/igareck/anti-dpi-for-russia — the strategy catalogue\n" +
		version + " at commit " + rev + ".\n\n" +
		"Copyright Igor Krauch (github.com/igareck).\n\n" +
		"They are distributed under the GNU General Public License version 3, the\n" +
		"license of that project and of Vair; its full text is in\n" +
		"licenses/GPL-3.0.txt.\n\n" +
		"Taken, and what was changed:\n" + strings.Join(listed, "\n") + "\n\n" +
		"vpn/auto.txt runs some of them among its strategies; its header says which.\n\n" +
		"Every strategy is one zapret2 profile of desync options. Vair applies it to\n" +
		"the TLS handshake of the VPN servers it connects to and tests, not to every\n" +
		"handshake of the machine as the original program does.\n"
	if err := os.WriteFile(filepath.Join(out, "licenses", "igareck.txt"), []byte(notice), 0o644); err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(out, "licenses", "GPL-3.0.txt"), gpl, 0o644)
}

// updateSpec puts the strategies into bundle.json's "vpn" list: the entries
// this tool wrote before ("ig-") are replaced, the rest kept, and the notices
// are listed among the files.
func updateSpec(path string, ported []zapret.Preset) error {
	s, err := bundlespec.Read(path)
	if err != nil {
		return err
	}
	var keep []zapret.Preset
	for _, v := range s.VPN {
		if !strings.HasPrefix(v.ID, "ig-") {
			keep = append(keep, v)
		}
	}
	s.VPN = append(keep, ported...)
	for _, f := range []string{"licenses/igareck.txt", "licenses/GPL-3.0.txt"} {
		if !bundlespec.Contains(s.Files, f) {
			s.Files = append(s.Files, f)
		}
	}
	return bundlespec.Write(path, s)
}
