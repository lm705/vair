// Command port-zapretgui carries Zapret GUI's strategies (loop-uh; MIT,
// © censorliber) over into Vair's DPI bundle, as NetZapret ships them
// (github.com/RixyPow/netzapret, presets/ — Zapret GUI's own and the
// "Universal" ones NetZapret composes from the same sections, MIT).
//
// Usage, from dev/ (the NetZapret checkout is data: it is read, never run):
//
//	go run ./scripts/port-zapretgui -src <netzapret checkout> -rev <commit>
//
// It writes bundle/src/presets/zapretgui/*.txt, the lists and blobs they read
// (bundle/src/lists/zapretgui/, bundle/src/bin/zapretgui/), and puts the
// strategies into bundle.json (replacing the "zg-" entries it wrote before).
// Then bump the bundle version, build and sign as usual.
//
// What is carried over, and how, so that a strategy does what it does in Zapret
// GUI:
//
//   - each profile keeps its filters, payloads, ranges, inline exclusions and
//     desync calls as they are, in the file's order. Two desync functions are
//     Zapret GUI's own Lua, which the bundle does not carry: tls_multisplit_sni
//     becomes zapret2's multidisorder with the arguments that make it the same
//     function (translateDesync), and hostfakesplit_multi is called by name —
//     lua/vair.lua has it, written for Vair to do what Zapret GUI's does. A
//     preset that calls any other function of theirs is not carried over.
//   - the engine-wide options stay (--ipcache-*, --ctrack-*), and so do the
//     captures by content (--wf-raw-part for STUN and Discord's voice) its
//     voice profile needs, inline; the other capture options and the Lua
//     loading are the service's.
//   - a profile keeps its own lists, by name or by address, and is marked for
//     the Vair set they belong to (serviceOf; by address only where the
//     addresses are the service's own, ownAddresses): "#@list discord lists/zapretgui/discord-updates.txt" runs
//     with Zapret GUI's list of Discord's update servers, when the user chose
//     Discord. So every list keeps its own strategy, as in Zapret GUI. Profiles
//     only for sites Vair has no set for, and the exclusions by whole lists
//     (pass for Russian addresses) are left out: in Vair the bypass is for the
//     chosen sites.
//   - the first general list ("other", "russia-blacklist", "ipset-all", …) becomes the
//     "#@sites *" fallback, last in the file: every chosen site and the user's
//     own domains that no list above took. A profile with no list at all is for
//     everything: on STUN/Discord's voice it is the "#@game" section (voice and
//     games, the game filter), otherwise "#@sites *" where it stands.
package main

import (
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"vair/helper/zapret"
	"vair/scripts/internal/bundlespec"
)

// presets are the files carried over: those whose desync calls only zapret2's
// own functions and the two above. Default v1 (tls_aggressive), "shadow probes"
// and "white sni" (shadow_probe, white_seqovl) and V13 YT FIX (NetZapret's
// nz_first2) are not.
var presets = []struct{ file, id, name string }{
	{"Universal V13.txt", "zg-universal-v13", "Zapret GUI · Universal V13"},
	{"Universal V13 Lite.txt", "zg-universal-v13-lite", "Zapret GUI · Universal V13 Lite"},
	{"Universal V12.txt", "zg-universal-v12", "Zapret GUI · Universal V12"},
	{"Universal V12 Lite.txt", "zg-universal-v12-lite", "Zapret GUI · Universal V12 Lite"},
	{"Universal V11.txt", "zg-universal-v11", "Zapret GUI · Universal V11"},
	{"Universal V11 Lite.txt", "zg-universal-v11-lite", "Zapret GUI · Universal V11 Lite"},
	{"Universal V10.txt", "zg-universal-v10", "Zapret GUI · Universal V10"},
	{"Universal V9.txt", "zg-universal-v9", "Zapret GUI · Universal V9"},
	{"Universal V8.txt", "zg-universal-v8", "Zapret GUI · Universal V8"},
	{"Default v2 (game filter).txt", "zg-default-v2", "Zapret GUI · Default v2"},
	{"Default v3 (game filter).txt", "zg-default-v3", "Zapret GUI · Default v3"},
	{"Default v4 (game filter).txt", "zg-default-v4", "Zapret GUI · Default v4"},
	{"Default v5 (game filter).txt", "zg-default-v5", "Zapret GUI · Default v5"},
	{"Default + YouTube no QUIC + wssize.txt", "zg-default-yt-noquic", "Zapret GUI · Default + YouTube no QUIC + wssize"},
	{"ALL TCP & UDP multisplit_stun.txt", "zg-all-multisplit-stun", "Zapret GUI · ALL TCP & UDP multisplit + STUN"},
}

// serviceOf maps a Zapret GUI list (its file name, lower case) to the Vair set
// it belongs to.
var serviceOf = map[string]string{
	"discord.txt": "discord", "discord-updates.txt": "discord", "discord-media.txt": "discord",
	"discord-images.txt": "discord", "russia-discord.txt": "discord", "ipset-discord.txt": "discord",
	"russia-discord-ipset.txt": "discord",
	"youtube.txt":              "youtube", "youtube_v2.txt": "youtube", "youtubeq.txt": "youtube", "youtubegv.txt": "youtube",
	"googlevideo.txt": "youtube", "i-ytimg.txt": "youtube", "list-google.txt": "youtube",
	"russia-youtube.txt": "youtube", "russia-youtubeq.txt": "youtube", "ipset-youtube.txt": "youtube",
	"ipset-googlevideo.txt": "youtube", "ipset-i-ytimg.txt": "youtube", "ipset-russia-youtube.txt": "youtube",
	"ipset-russia-youtube-rtmps.txt": "youtube", "russia-youtube-rtmps.txt": "youtube",
	"facebook.txt": "meta", "instagram.txt": "meta", "faceinsta.txt": "meta", "nz-facebook.txt": "meta",
	"ipset-facebook.txt": "meta", "ipset-instagram.txt": "meta",
	"twitter.txt": "x", "twimg.txt": "x", "nz-twitter.txt": "x", "ipset-twitter.txt": "x",
	"telegram.txt": "telegram", "ipset-telegram.txt": "telegram",
	"whatsapp.txt": "whatsapp", "static-whatsapp-net.txt": "whatsapp", "ipset-whatsapp.txt": "whatsapp",
	"ipset-static-whatsapp-net.txt": "whatsapp",
	"signal.txt":                    "signal", "nz-signal.txt": "signal",
	"linkedin.txt":  "linkedin",
	"rutracker.txt": "rutracker", "rutracker-ip.txt": "rutracker", "ipset-rutracker.txt": "rutracker",
	"tiktok.txt": "tiktok",
}

// ownAddresses are the lists of addresses carried over: those whose every range
// is the service's own (Telegram publishes its networks). The others hold ranges
// that other sites share — Cloudflare's and Google's in Discord's list, Fastly's
// in X's, Google's whole networks in YouTube's, addresses from 2017 in
// WhatsApp's — and a profile by them takes connections to sites the user did not
// choose: under Discord's list a site behind Cloudflare got Discord's syndata
// and did not open. Those profiles are left out; the same sets' profiles by name
// stay.
var ownAddresses = set("ipset-telegram.txt")

// fallbackLists are the general lists (ipset-all: every blocked address): the
// first profile on one becomes "*".
var fallbackLists = set("other.txt", "russia-blacklist.txt", "list-general.txt", "ipset-all.txt")

// stock are the desync functions of zapret2's standard Lua (zapret-lib,
// zapret-antidpi, zapret-auto) and the one lua/vair.lua adds;
// tls_multisplit_sni is translated.
var stock = set("pass", "drop", "send", "fake", "multisplit", "multidisorder", "multidisorder_legacy",
	"fakedsplit", "fakeddisorder", "hostfakesplit", "syndata", "tcpseg", "oob", "udplen", "wsize", "wssize",
	"rst", "synack", "synack_split", "pktmod", "http_domcase", "http_hostcase", "http_methodeol",
	"http_unixeol", "dht_dn", "circular", "repeater", "tls_client_hello_clone", "hostfakesplit_multi")

// globals are the engine-wide options kept (the helper's engineGlobals).
var globals = set("--ctrack-disable", "--ctrack-timeouts", "--ipcache-lifetime", "--ipcache-hostname", "--payload-disable", "--reasm-disable")

// rawParts are the WinDivert captures by content kept for the voice profile.
var rawParts = []string{"windivert_part.discord_media.txt", "windivert_part.stun.txt"}

func set(xs ...string) map[string]bool {
	m := make(map[string]bool, len(xs))
	for _, x := range xs {
		m[x] = true
	}
	return m
}

func main() {
	src := flag.String("src", "", "NetZapret checkout (presets/ and vendor/zapret-gui/)")
	out := flag.String("out", "bundle/src", "bundle source directory to write into")
	rev := flag.String("rev", "", "the NetZapret commit being ported, for the headers")
	flag.Parse()
	if *src == "" || *rev == "" {
		fmt.Fprintln(os.Stderr, "port-zapretgui: -src and -rev are required")
		os.Exit(2)
	}
	if err := run(*src, *out, *rev); err != nil {
		fmt.Fprintln(os.Stderr, "port-zapretgui:", err)
		os.Exit(1)
	}
}

const (
	listDir = "lists/zapretgui/"
	binDir  = "bin/zapretgui/"
)

func run(src, out, rev string) error {
	spec, err := bundlespec.Read(filepath.Join(out, "bundle.json"))
	if err != nil {
		return err
	}
	parts := map[string]string{}
	for _, f := range rawParts {
		raw, err := os.ReadFile(filepath.Join(src, "vendor", "zapret-gui", "windivert.filter", f))
		if err != nil {
			return err
		}
		parts[f] = strings.Join(strings.Fields(string(raw)), " ")
	}
	// Start from empty output directories: what a re-run no longer uses goes.
	for _, d := range []string{"presets/zapretgui", listDir, binDir} {
		if err := os.RemoveAll(filepath.Join(out, d)); err != nil {
			return err
		}
		if err := os.MkdirAll(filepath.Join(out, d), 0o755); err != nil {
			return err
		}
	}
	var ported []zapret.Preset
	bins := map[string]bool{}
	lists := map[string]bool{}
	for _, p := range presets {
		raw, err := os.ReadFile(filepath.Join(src, "presets", p.file))
		if err != nil {
			return err
		}
		pr := porter{file: p.file, rev: rev, parts: parts}
		text, err := pr.port(string(raw))
		if err != nil {
			return fmt.Errorf("%s: %w", p.file, err)
		}
		for _, b := range pr.bins {
			bins[b] = true
		}
		for _, l := range pr.lists {
			lists[l] = true
		}
		rel := "presets/zapretgui/" + strings.TrimPrefix(p.id, "zg-") + ".txt"
		if err := os.WriteFile(filepath.Join(out, rel), []byte(text), 0o644); err != nil {
			return err
		}
		ported = append(ported, zapret.Preset{ID: p.id, Name: map[string]string{"en": p.name, "ru": p.name}, File: rel, Group: "zapretgui"})
		fmt.Printf("%-40s %2d sections; left out: %s\n", p.file, pr.kept, pr.leftOut())
	}
	// Zapret GUI's own files are in vendor/zapret-gui; NetZapret's ("nz-" in a
	// preset) are its config/lists and config/blobs, as its build lays them out.
	copyAll := func(from, nzFrom, to string, names map[string]bool, text bool) error {
		for name := range names {
			path := filepath.Join(src, "vendor", "zapret-gui", from, name)
			if rest, ok := strings.CutPrefix(name, "nz-"); ok {
				path = filepath.Join(src, "config", nzFrom, rest)
			}
			data, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			if text {
				data = []byte(strings.ReplaceAll(string(data), "\r\n", "\n"))
			}
			if err := os.WriteFile(filepath.Join(out, to, name), data, 0o644); err != nil {
				return err
			}
		}
		return nil
	}
	if err := copyAll("bin", "blobs", binDir, bins, false); err != nil {
		return err
	}
	if err := copyAll("lists", "lists", listDir, lists, true); err != nil {
		return err
	}
	fmt.Printf("%d lists, %d blobs\n", len(lists), len(bins))

	var keep []zapret.Preset
	for _, p := range spec.Presets {
		if !strings.HasPrefix(p.ID, "zg-") {
			keep = append(keep, p)
		}
	}
	spec.Presets = append(keep, ported...)
	for _, f := range []string{zapret.VairLua, "licenses/zapret-gui.txt"} {
		if !bundlespec.Contains(spec.Files, f) {
			spec.Files = append(spec.Files, f)
		}
	}
	return bundlespec.Write(filepath.Join(out, "bundle.json"), spec)
}

// ref is one include list of a profile that belongs to a Vair set.
type ref struct {
	svc  string
	addr bool   // an IP list (--ipset)
	file string // bundle path
}

// profile is one --new-separated profile of a preset.
type profile struct {
	opts     []string // kept options, in order
	refs     []ref    // its lists that belong to a Vair set
	hosts    bool     // it names hosts (a hostlist)
	ips      bool     // it names addresses (an ipset)
	general  bool     // it names a general list
	unmapped bool     // it names a list of sites Vair has no set for
	shared   bool     // it names a set's addresses that other sites share
	skip     bool     // --skip: Zapret GUI has it turned off
	l7       string
	udp      bool
	funcs    []string
}

type porter struct {
	file, rev string
	parts     map[string]string

	kept     int
	why      map[string]int
	bins     []string
	lists    []string
	globals  []string
	usesPart map[string]bool
}

func (p *porter) drop(reason string) {
	if p.why == nil {
		p.why = map[string]int{}
	}
	p.why[reason]++
}

func (p *porter) leftOut() string {
	var ks []string
	for k := range p.why {
		ks = append(ks, k)
	}
	sort.Strings(ks)
	var out []string
	for _, k := range ks {
		out = append(out, fmt.Sprintf("%d %s", p.why[k], k))
	}
	if len(out) == 0 {
		return "none"
	}
	return strings.Join(out, ", ")
}

var (
	blobDef  = regexp.MustCompile(`^--blob=([A-Za-z0-9_]+):(.*)$`)
	listName = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]*\.txt$`)
)

// port turns one preset into Vair's form. Zapret GUI writes one option a line.
func (p *porter) port(raw string) (string, error) {
	var toks []string
	for _, line := range strings.Split(strings.ReplaceAll(raw, "\r", ""), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if !strings.HasPrefix(line, "--") {
			return "", fmt.Errorf("a line that is not an option: %q", line)
		}
		toks = append(toks, line)
	}
	blobs := map[string]string{} // name → definition value
	var blobOrder []string
	p.usesPart = map[string]bool{}
	var profs []profile
	cur := profile{}
	flush := func() {
		profs = append(profs, cur)
		cur = profile{}
	}
	addList := func(value string, addr bool) error {
		base := strings.ToLower(filepath.Base(filepath.FromSlash(value)))
		if !listName.MatchString(base) {
			return fmt.Errorf("a list of an unexpected name: %s", value)
		}
		if addr {
			cur.ips = true
		} else {
			cur.hosts = true
		}
		switch s, ok := serviceOf[base]; {
		case ok && addr && !ownAddresses[base]:
			cur.shared = true
		case ok:
			cur.refs = append(cur.refs, ref{s, addr, listDir + base})
			if !contains(p.lists, base) {
				p.lists = append(p.lists, base)
			}
		case fallbackLists[base]:
			cur.general = true
		default:
			cur.unmapped = true
		}
		return nil
	}
	for _, t := range toks {
		name, value, _ := strings.Cut(t, "=")
		switch {
		case t == "--new":
			flush()
		case name == "--blob":
			m := blobDef.FindStringSubmatch(t)
			if m == nil || !(strings.HasPrefix(m[2], "@bin/") || strings.HasPrefix(m[2], "0x")) {
				return "", fmt.Errorf("a blob of an unexpected form: %s", t)
			}
			if _, seen := blobs[m[1]]; !seen {
				blobOrder = append(blobOrder, m[1])
			}
			blobs[m[1]] = m[2]
		case globals[name]:
			if !contains(p.globals, t) {
				p.globals = append(p.globals, t)
			}
		case name == "--wf-raw-part":
			p.usesPart[filepath.Base(value)] = true
		case name == "--hostlist":
			if err := addList(value, false); err != nil {
				return "", err
			}
		case name == "--ipset":
			if err := addList(value, true); err != nil {
				return "", err
			}
		case name == "--hostlist-domains":
			// A fixed list in winws2 (the names as written, not their
			// subdomains); a list file would widen it. Not carried over.
			cur.hosts = true
			cur.unmapped = true
		case name == "--ipset-ip":
			cur.ips = true
			cur.unmapped = true
		case name == "--hostlist-exclude" || name == "--ipset-exclude":
			// whole exclusion lists (Russian addresses): not carried over
		case name == "--skip":
			cur.skip = true
		case name == "--name" || name == "--comment" || name == "--lua-init" || strings.HasPrefix(name, "--wf-"):
			// a label, or the service's
		case name == "--lua-desync":
			fn, _, _ := strings.Cut(value, ":")
			cur.funcs = append(cur.funcs, fn)
			cur.opts = append(cur.opts, t)
		case name == "--filter-udp":
			cur.udp = true
			cur.opts = append(cur.opts, t)
		case name == "--filter-l7":
			cur.l7 = value
			cur.opts = append(cur.opts, t)
		default:
			cur.opts = append(cur.opts, t)
		}
	}
	flush()

	type sec struct {
		mark string
		p    profile
	}
	var secs []sec
	var fallback *profile
	for i := range profs {
		pf := profs[i]
		if len(pf.funcs) == 0 {
			continue // globals only
		}
		if pf.skip {
			p.drop("turned off (--skip)")
			continue
		}
		for _, f := range pf.funcs {
			if f != "tls_multisplit_sni" && !stock[f] {
				return "", fmt.Errorf("profile %d calls %s, Zapret GUI's own Lua", i, f)
			}
		}
		if pf.hosts && pf.ips {
			// zapret takes such a profile only where both match; split into
			// sections it would be taken where either does.
			return "", fmt.Errorf("profile %d names both hosts and addresses", i)
		}
		onlyPass := len(pf.funcs) == 1 && pf.funcs[0] == "pass"
		switch {
		case !pf.hosts && !pf.ips:
			mark := "#@sites *"
			if strings.Contains(pf.l7, "stun") || strings.Contains(pf.l7, "discord") {
				mark = "#@game"
			}
			secs = append(secs, sec{mark, pf})
			p.kept++
		case pf.general && !onlyPass:
			if fallback == nil {
				fp := pf
				fallback = &fp
				p.kept++
			} else {
				p.drop("a later general list")
			}
		case len(pf.refs) > 0:
			// One section per set, each with that set's lists of the profile.
			var order []string
			bySvc := map[string][]string{}
			for _, r := range pf.refs {
				if _, ok := bySvc[r.svc]; !ok {
					order = append(order, r.svc)
				}
				bySvc[r.svc] = appendOnce(bySvc[r.svc], r.file)
			}
			mark := "#@list "
			if pf.ips {
				mark = "#@addr "
			}
			for _, s := range order {
				secs = append(secs, sec{mark + s + " " + strings.Join(bySvc[s], " "), pf})
			}
			p.kept++
		case onlyPass:
			p.drop("pass exclusions")
		case pf.shared && !pf.unmapped:
			p.drop("by addresses other sites share")
		default:
			p.drop("for sites Vair has no set for")
		}
	}
	if fallback != nil {
		secs = append(secs, sec{"#@sites *", *fallback})
	}
	if len(secs) == 0 {
		return "", fmt.Errorf("nothing to carry over")
	}

	usedBlob := map[string]bool{}
	var body strings.Builder
	for _, s := range secs {
		body.WriteString(s.mark + "\n")
		var line []string
		for _, o := range s.p.opts {
			if v, ok := strings.CutPrefix(o, "--lua-desync="); ok {
				o = "--lua-desync=" + renameBlobs(translateDesync(v), blobs, usedBlob)
			}
			line = append(line, o)
		}
		if s.mark == "#@game" && !s.p.udp {
			// No port filter: Zapret GUI catches the voice by its content.
			for _, f := range rawParts {
				if p.usesPart[f] {
					line = append(line, `"--wf-raw-part=`+p.parts[f]+`"`)
				}
			}
		}
		body.WriteString(strings.Join(line, "\n  ") + "\n  --new\n\n")
	}

	var b strings.Builder
	fmt.Fprintf(&b, "# Zapret GUI · %s — Zapret GUI's strategy as NetZapret ships it\n", strings.TrimSuffix(p.file, ".txt"))
	fmt.Fprintf(&b, "# (github.com/RixyPow/netzapret, presets/%s @%s).\n", p.file, p.rev)
	b.WriteString("# Generated by scripts/port-zapretgui; do not edit by hand, re-run the port.\n")
	b.WriteString("# Zapret GUI: loop-uh, MIT, (c) 2025-2026 censorliber; NetZapret: MIT, (c) RixyPow;\n")
	b.WriteString("# see licenses/zapret-gui.txt. tls_multisplit_sni is written as the multidisorder\n")
	b.WriteString("# it is; hostfakesplit_multi is lua/vair.lua's.\n")
	b.WriteString("#\n")
	b.WriteString("# Sections: \"#@list <set> <lists>\" with Zapret GUI's own lists of that set's\n")
	b.WriteString("# sites (\"#@addr\": its lists of addresses), when you chose the set; \"#@sites *\"\n")
	b.WriteString("# for every chosen site and your own domains; \"#@game\" (voice) with the game\n")
	b.WriteString("# filter on.\n\n")
	for _, name := range blobOrder {
		if !usedBlob[name] {
			continue
		}
		v := blobs[name]
		if f, ok := strings.CutPrefix(v, "@bin/"); ok {
			p.bins = append(p.bins, f)
			v = "@" + binDir + f
		}
		fmt.Fprintf(&b, "--blob=zg_%s:%s\n", name, v)
	}
	for _, g := range p.globals {
		b.WriteString(g + "\n")
	}
	b.WriteString("\n")
	b.WriteString(body.String())
	return b.String(), nil
}

// tlsMultisplitSNIPos are the split positions Zapret GUI's tls_multisplit_sni
// always uses (custom_funcs.lua).
const tlsMultisplitSNIPos = "1,host-2,host,host+1,host+2,midsld-1,midsld,midsld+1,sld,sld+1,sld+2,endhost-2,endhost-1,endhost,sniext,sniext+1,sniext+2"

// translateDesync rewrites a call of Zapret GUI's tls_multisplit_sni into
// zapret2's multidisorder, which is the same function: the parts in reverse
// order, the second one in the original order prefixed with seqovl bytes of the
// pattern (cancelled the same way when it does not fit before the first split),
// the original dropped. What differs is only the defaults, so they are given:
// the positions, seqovl 211, the fake_default_tls pattern, and the TLS
// ClientHello it acts on. Other calls are returned as they are.
func translateDesync(v string) string {
	fn, rest, _ := strings.Cut(v, ":")
	if fn != "tls_multisplit_sni" {
		return v
	}
	args := map[string]string{}
	var order []string
	if rest != "" {
		for _, a := range strings.Split(rest, ":") {
			k, val, _ := strings.Cut(a, "=")
			if _, ok := args[k]; !ok {
				order = append(order, k)
			}
			args[k] = val
		}
	}
	seqovl := args["seqovl"]
	if seqovl == "" {
		seqovl = "211"
	}
	pat := args["seqovl_pattern"]
	if pat == "" {
		pat = "fake_default_tls"
	}
	out := []string{"multidisorder", "pos=" + tlsMultisplitSNIPos, "seqovl=" + seqovl, "seqovl_pattern=" + pat, "payload=tls_client_hello"}
	for _, k := range order {
		switch k {
		case "seqovl", "seqovl_pattern", "pos", "payload":
			continue
		}
		if args[k] == "" {
			out = append(out, k)
		} else {
			out = append(out, k+"="+args[k])
		}
	}
	return strings.Join(out, ":")
}

var blobArg = regexp.MustCompile(`(^|:)(blob|seqovl_pattern|pattern|fallback)=([A-Za-z0-9_]+)`)

// renameBlobs points a call's blob arguments at the renamed blobs, for the
// blobs the preset defines (zapret2's built-in ones keep their names).
func renameBlobs(o string, defs map[string]string, used map[string]bool) string {
	return blobArg.ReplaceAllStringFunc(o, func(m string) string {
		s := blobArg.FindStringSubmatch(m)
		if _, ok := defs[s[3]]; !ok {
			return m
		}
		used[s[3]] = true
		return s[1] + s[2] + "=zg_" + s[3]
	})
}

func contains(xs []string, x string) bool {
	for _, y := range xs {
		if y == x {
			return true
		}
	}
	return false
}

func appendOnce(xs []string, x string) []string {
	if contains(xs, x) {
		return xs
	}
	return append(xs, x)
}
