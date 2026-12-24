package main

import (
	"fmt"
	"path"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// The translation of one Flowseal strategy file. Flowseal's strategies are
// zapret1 command lines (winws, --dpi-desync=…); Vair runs zapret2 (winws2 and
// nfqws2, --lua-desync=…). zapret2's own manual ("Примеры портирования
// стратегий nfqws1") gives the mapping, and this follows it:
//
//	--dpi-desync=fake            fake instances, one --payload per payload type,
//	                             with the profile's fooling and repeats
//	--dpi-desync=X,Y             two instances, in that order
//	fooling ts                   tcp_ts=-600000 (zapret1's --dpi-desync-ts-increment)
//	fooling badseq               tcp_seq=<badseq-increment, -10000>:tcp_ack=-66000:tcp_ts_up
//	fooling md5sig               tcp_md5
//	--dpi-desync-repeats=N       repeats=N
//	--ip-id=zero                 ip_id=zero on every instance (it is about every
//	                             packet the engine generates)
//	--dpi-desync-fake-tls=F      blob F for tls_client_hello; "!" = the built-in fake
//	--dpi-desync-fake-tls-mod=M  tls_mod=M on the fakes it applies to
//	split-pos / split-seqovl /   pos= / seqovl= / seqovl_pattern=
//	split-seqovl-pattern
//	fakedsplit-pattern           pattern=
//	hostfakesplit-mod host=H     host=H
//
// zapret1 sent fooling and repeats only with the fakes, never with the pieces
// of the real request; in zapret2 they are arguments of every function, so they
// go only on fake, fakedsplit, fakeddisorder and hostfakesplit (which apply
// them to their fakes only), never on multisplit or multidisorder, where they
// would corrupt or repeat the real data. Lua is cut off after the tenth data
// packet of a TCP connection (--out-range=-d10), as zapret2's own ports do.
//
// Flowseal's ipset profiles (ipset-all.txt, and its game filter over it) go to
// "#@ipset" / "#@ipset game" sections: they run only when the user turns on the
// IP set (lists/flowseal-ipset.txt, Flowseal's full list) and, for the game
// ones, the game filter — on Flowseal's default game ports, 1024-65535. Their
// exclusions (list-exclude.txt) come along: those are sites Flowseal found the
// address rules break.
//
// What is not ported, and why, is written into the preset as a comment:
//   - a profile with no host list at all (ALT5's syndata): it would desync every
//     connection on its ports, not the chosen sites;
//   - hostfakesplit's altorder=1, which zapret2's hostfakesplit does not have:
//     the default order is used.

// fsProfile is one zapret1 profile, parsed.
type fsProfile struct {
	src      string // the original options, for the comment
	tcp, udp string
	l7       []string
	hostlist []string // list-*.txt names
	domains  string   // --hostlist-domains
	ipset    bool
	l3       string
	// hostExclude is Flowseal's list-exclude.txt, when the profile names it.
	hostExclude []string

	desync     []string
	repeats    int
	fooling    []string
	badseqInc  *int
	tsInc      *int
	splitPos   string
	seqovl     int
	seqovlPat  string
	fdPattern  string
	hfsHost    string
	hfsAlt     bool
	hfsMidhost string
	ipIDZero   bool
	anyProto   bool
	cutoff     string

	tls       []tlsFake
	tlsMod    string // the last --dpi-desync-fake-tls-mod
	tlsModSet bool
	http      []string
	quic      []string
	discord   []string
	stun      []string
	unknown   []string
}

type tlsFake struct {
	blob   string // a value as written: file, 0xHEX or "!"
	mod    string
	modSet bool
}

// Blobs is what the translator knows of the fake payload files: which are TLS
// ClientHellos (tls_mod applies to those only) — filled from the files.
type Blobs struct {
	// Kind maps a file's base name to "tls", "quic", "stun" or "data".
	Kind map[string]string
	// Used collects the files a preset reads, base name → blob variable.
	Used map[string]string
}

// Port is one translated strategy file.
type Port struct {
	Text  string   // the preset
	Files []string // the blob files it loads (base names)
	Notes []string // what was not ported
}

// parseBatCommand pulls winws's arguments out of a Flowseal .bat: the text after
// `winws.exe"`, with cmd's ^ line continuations joined, then split the way cmd
// splits it — on spaces outside double quotes, quotes removed, ^ escaping the
// next character outside quotes. %BIN% and %LISTS% become bin/ and lists/; any
// other %VAR% is left as it is (the profiles that use one are not ported).
func parseBatCommand(bat string) ([]string, error) {
	bat = strings.ReplaceAll(bat, "\r\n", "\n")
	i := strings.Index(bat, `winws.exe"`)
	if i < 0 {
		return nil, fmt.Errorf("no winws.exe command line")
	}
	var line strings.Builder
	for _, l := range strings.Split(bat[i+len(`winws.exe"`):], "\n") {
		l = strings.TrimRight(l, " \t")
		if strings.HasSuffix(l, "^") {
			line.WriteString(strings.TrimSuffix(l, "^"))
			line.WriteByte(' ')
			continue
		}
		line.WriteString(l)
		break
	}
	s := strings.NewReplacer("%BIN%", "bin/", "%LISTS%", "lists/", `%~dp0`, "").Replace(line.String())
	var toks []string
	var cur strings.Builder
	in, quoted := false, false
	for j := 0; j < len(s); j++ {
		c := s[j]
		switch {
		case c == '"':
			quoted = !quoted
			in = true
		case c == '^' && !quoted && j+1 < len(s):
			j++
			cur.WriteByte(s[j])
			in = true
		case (c == ' ' || c == '\t') && !quoted:
			if in {
				toks = append(toks, cur.String())
				cur.Reset()
				in = false
			}
		default:
			cur.WriteByte(c)
			in = true
		}
	}
	if quoted {
		return nil, fmt.Errorf("a quote is never closed")
	}
	if in {
		toks = append(toks, cur.String())
	}
	return toks, nil
}

// splitProfiles cuts the arguments at --new, dropping the WinDivert capture
// globals (--wf-*): what Vair captures is the service's to decide.
func splitProfiles(args []string) [][]string {
	var out [][]string
	var cur []string
	for _, a := range args {
		if a == "--new" {
			out = append(out, cur)
			cur = nil
			continue
		}
		if strings.HasPrefix(a, "--wf-") {
			continue
		}
		cur = append(cur, a)
	}
	if len(cur) > 0 {
		out = append(out, cur)
	}
	return out
}

func parseProfile(toks []string) (*fsProfile, error) {
	p := &fsProfile{src: strings.Join(toks, " "), repeats: 1}
	num := func(name, v string) (int, error) {
		n, err := strconv.Atoi(v)
		if err != nil {
			return 0, fmt.Errorf("%s=%q is not a number", name, v)
		}
		return n, nil
	}
	for _, t := range toks {
		name, v, _ := strings.Cut(t, "=")
		var err error
		switch name {
		case "--filter-tcp":
			p.tcp = v
		case "--filter-udp":
			p.udp = v
		case "--filter-l7":
			p.l7 = strings.Split(v, ",")
		case "--filter-l3":
			p.l3 = v
		case "--hostlist":
			p.hostlist = append(p.hostlist, path.Base(v))
		case "--hostlist-domains":
			p.domains = v
		case "--hostlist-exclude":
			// Flowseal's sites to leave alone. A hostlist profile carries only the
			// chosen sites, so it needs none; an address profile keeps it.
			if path.Base(v) == "list-exclude.txt" {
				p.hostExclude = append(p.hostExclude, path.Base(v))
			}
		case "--hostlist-exclude-domains", "--ipset-exclude":
			// A domain or two, and the LAN ranges WinDivert and the engine leave
			// alone already.
		case "--ipset":
			p.ipset = true
		case "--ip-id":
			if v != "zero" {
				return nil, fmt.Errorf("--ip-id=%s is not handled", v)
			}
			p.ipIDZero = true
		case "--dpi-desync":
			p.desync = strings.Split(v, ",")
		case "--dpi-desync-repeats":
			p.repeats, err = num(name, v)
		case "--dpi-desync-fooling":
			p.fooling = strings.Split(v, ",")
		case "--dpi-desync-badseq-increment":
			n, e := num(name, v)
			p.badseqInc, err = &n, e
		case "--dpi-desync-ts-increment":
			n, e := num(name, v)
			p.tsInc, err = &n, e
		case "--dpi-desync-split-pos":
			p.splitPos = v
		case "--dpi-desync-split-seqovl":
			p.seqovl, err = num(name, v)
		case "--dpi-desync-split-seqovl-pattern":
			p.seqovlPat = v
		case "--dpi-desync-fakedsplit-pattern":
			p.fdPattern = v
		case "--dpi-desync-hostfakesplit-mod":
			for _, m := range strings.Split(v, ",") {
				k, val, _ := strings.Cut(m, "=")
				switch k {
				case "host":
					p.hfsHost = val
				case "altorder":
					p.hfsAlt = val == "1"
				case "midhost":
					p.hfsMidhost = val
				default:
					return nil, fmt.Errorf("hostfakesplit-mod %q is not handled", m)
				}
			}
		case "--dpi-desync-fake-tls":
			// zapret1 gives each fake the mod set before it; a mod after the last
			// fake replaces that fake's (nfqws.c, IDX_DPI_DESYNC_FAKE_TLS[_MOD]).
			p.tls = append(p.tls, tlsFake{blob: v, mod: p.tlsMod, modSet: p.tlsModSet})
		case "--dpi-desync-fake-tls-mod":
			p.tlsMod, p.tlsModSet = v, true
			if n := len(p.tls); n > 0 {
				p.tls[n-1].mod, p.tls[n-1].modSet = v, true
			}
		case "--dpi-desync-fake-http":
			p.http = append(p.http, v)
		case "--dpi-desync-fake-quic":
			p.quic = append(p.quic, v)
		case "--dpi-desync-fake-discord":
			p.discord = append(p.discord, v)
		case "--dpi-desync-fake-stun":
			p.stun = append(p.stun, v)
		case "--dpi-desync-fake-unknown", "--dpi-desync-fake-unknown-udp":
			p.unknown = append(p.unknown, v)
		case "--dpi-desync-any-protocol":
			p.anyProto = v != "0"
		case "--dpi-desync-cutoff":
			p.cutoff = v
		default:
			return nil, fmt.Errorf("option %s is not handled", name)
		}
		if err != nil {
			return nil, err
		}
	}
	return p, nil
}

// gamePorts is Flowseal's game-filter range when the filter is on (service.bat:
// GameFilterTCPRange / GameFilterUDPRange).
const gamePorts = "1024-65535"

// sites decides which section a profile goes to: "*" (Flowseal's general list,
// which Vair's selection replaces), a service id, "game", "ipset",
// "ipset game", or "" with the reason it is not ported.
func (p *fsProfile) sites() (string, string) {
	switch {
	case p.ipset && strings.Contains(p.tcp+p.udp, "%GameFilter"):
		return "ipset game", ""
	case p.ipset:
		return "ipset", ""
	case strings.Contains(p.tcp+p.udp, "%"):
		return "", "it uses a variable of Flowseal's (" + p.tcp + p.udp + ")"
	case p.domains == "discord.media":
		return "discord", ""
	case p.domains != "":
		return "", "it names its own domains (" + p.domains + ")"
	}
	for _, h := range p.hostlist {
		switch h {
		case "list-google.txt":
			return "youtube", ""
		case "list-general.txt":
			return "*", ""
		}
	}
	if len(p.hostlist) > 0 {
		return "", "its host list " + strings.Join(p.hostlist, ",") + " has no Vair service"
	}
	if p.udp != "" && containsAny(p.l7, "discord", "stun") {
		return "game", ""
	}
	return "", "it has no host list, so it would desync every connection on its ports, not the chosen sites"
}

func containsAny(xs []string, ys ...string) bool {
	for _, x := range xs {
		for _, y := range ys {
			if x == y {
				return true
			}
		}
	}
	return false
}

var (
	blobVarRE = regexp.MustCompile(`[^a-z0-9_]+`)
	cutoffRE  = regexp.MustCompile(`^[nds][0-9]{1,6}$`)
)

// blobRef is how a preset names a zapret1 fake value: a hex literal stays inline,
// "!" is zapret2's built-in fake, a file becomes a --blob variable.
func (b *Blobs) blobRef(v, builtin string) (string, error) {
	switch {
	case v == "!":
		if builtin == "" {
			return "", fmt.Errorf("\"!\" has no built-in fake here")
		}
		return builtin, nil
	case strings.HasPrefix(v, "0x") || strings.HasPrefix(v, "0X"):
		return v, nil
	case strings.HasPrefix(v, "!") || strings.HasPrefix(v, "+"):
		return "", fmt.Errorf("fake %q (an offset into a fake) is not handled", v)
	}
	base := path.Base(v)
	if _, ok := b.Kind[base]; !ok {
		return "", fmt.Errorf("fake file %q is not among the blobs", base)
	}
	name := "fs_" + blobVarRE.ReplaceAllString(strings.ToLower(strings.TrimSuffix(base, ".bin")), "_")
	if len(name) > 64 {
		name = name[:64]
	}
	for other, taken := range b.Used {
		if taken == name && other != base {
			return "", fmt.Errorf("fake files %q and %q would share the name %s", other, base, name)
		}
	}
	b.Used[base] = name
	return name, nil
}

func (b *Blobs) isTLS(v string) bool {
	return v == "!" || b.Kind[path.Base(v)] == "tls"
}

// translate turns one profile into zapret2 lines.
func (b *Blobs) translate(p *fsProfile) ([]string, []string, error) {
	var notes []string
	if p.l3 != "" {
		return nil, nil, fmt.Errorf("--filter-l3 is not handled")
	}
	p.tcp = strings.ReplaceAll(p.tcp, "%GameFilterTCP%", gamePorts)
	p.udp = strings.ReplaceAll(p.udp, "%GameFilterUDP%", gamePorts)
	tcp := p.tcp != ""
	// zapret1's any-protocol desyncs every data packet, the ones no protocol
	// was recognised in too (fakes for them: fake-unknown). zapret2's functions
	// take only known payloads unless told otherwise: payload=~empty (all but
	// empty) on each instance is any-protocol.
	if !p.anyProto && len(p.unknown) > 0 {
		return nil, nil, fmt.Errorf("fake-unknown without any-protocol is never used")
	}
	anyArg := ""
	if p.anyProto {
		anyArg = ":payload=~empty"
	}
	// zapret1's cutoff "nN" (desync only the packets numbered below N) is a
	// zapret2 out-range with an exclusive upper bound.
	outRange := ""
	if p.cutoff != "" {
		if !cutoffRE.MatchString(p.cutoff) {
			return nil, nil, fmt.Errorf("cutoff %q is not handled", p.cutoff)
		}
		outRange = "<" + p.cutoff
	}

	// The fooling, as zapret2 arguments.
	var fool []string
	for _, f := range p.fooling {
		switch f {
		case "ts":
			inc := -600000
			if p.tsInc != nil {
				inc = *p.tsInc
			}
			fool = append(fool, "tcp_ts="+strconv.Itoa(inc))
		case "badseq":
			inc := -10000
			if p.badseqInc != nil {
				inc = *p.badseqInc
			}
			if inc != 0 {
				fool = append(fool, "tcp_seq="+strconv.Itoa(inc))
			}
			// zapret1's badseq also moved ack, and put the timestamp option first;
			// a Linux server drops the invalid-ack fake only in that order.
			fool = append(fool, "tcp_ack=-66000", "tcp_ts_up")
		case "md5sig":
			fool = append(fool, "tcp_md5")
		default:
			return nil, nil, fmt.Errorf("fooling %q is not handled", f)
		}
	}
	common := func(fake bool) string {
		var a []string
		if anyArg != "" {
			a = append(a, strings.TrimPrefix(anyArg, ":"))
		}
		if fake {
			a = append(a, fool...)
		}
		if p.ipIDZero {
			a = append(a, "ip_id=zero")
		}
		if fake && p.repeats > 1 {
			a = append(a, "repeats="+strconv.Itoa(p.repeats))
		}
		if len(a) == 0 {
			return ""
		}
		return ":" + strings.Join(a, ":")
	}

	var lines []string
	var payloads []string // what the split functions act on
	excl := ""
	if p.ipset && len(p.hostExclude) > 0 {
		// The sites Flowseal keeps out of its address rules.
		excl = " --hostlist-exclude=lists/flowseal-exclude.txt"
	}
	if tcp && (p.anyProto || containsAny(p.desync, "syndata")) {
		// Every protocol — or a SYN, before any protocol is known: no protocol
		// filter, every data packet to the splits.
		payloads = []string{"all"}
		if outRange == "" {
			outRange = "-d10"
		}
		lines = append(lines, "--filter-tcp="+p.tcp+excl+" --out-range="+outRange)
	} else if tcp {
		l7 := []string{"tls"}
		payloads = []string{"tls_client_hello"}
		if hasPort(p.tcp, 80) {
			l7 = []string{"http", "tls"}
			payloads = []string{"tls_client_hello", "http_req"}
		}
		if outRange == "" {
			outRange = "-d10"
		}
		lines = append(lines, "--filter-tcp="+p.tcp+" --filter-l7="+strings.Join(l7, ",")+excl+" --out-range="+outRange)
	} else {
		l7 := p.l7
		if len(l7) == 0 {
			l7 = []string{"quic"}
		}
		// A profile with no port filter (EXP's QUIC line) takes the protocol on
		// any port the capture brings in, in zapret2 as in zapret1.
		l := "--filter-l7=" + strings.Join(l7, ",")
		if p.anyProto && len(p.l7) == 0 {
			l = "" // every protocol
		}
		if p.udp != "" {
			l = strings.TrimSpace("--filter-udp=" + p.udp + " " + l)
		}
		l += excl
		if outRange != "" {
			l += " --out-range=" + outRange
		}
		lines = append(lines, l)
	}

	for _, mode := range p.desync {
		switch mode {
		case "fake":
			type pf struct {
				payload string
				fakes   []tlsFake
			}
			var per []pf
			if tcp {
				tls := p.tls
				if len(tls) == 0 {
					// No fake given: zapret1's own TLS fake, with rnd,rndsni,dupsid
					// unless a mod was set.
					m := tlsFake{blob: "!", mod: "rnd,rndsni,dupsid", modSet: true}
					if p.tlsModSet {
						m.mod = p.tlsMod
					}
					tls = []tlsFake{m}
				}
				per = append(per, pf{"tls_client_hello", tls})
				if hasPort(p.tcp, 80) || p.anyProto {
					per = append(per, pf{"http_req", plain(p.http, "fake_default_http")})
				}
				if p.anyProto {
					per = append(per, pf{"unknown", plain(p.unknown, "")})
				}
			} else if p.anyProto && len(p.l7) == 0 {
				// A game filter: whatever the protocol, the fake-unknown payloads.
				per = append(per, pf{"unknown", plain(p.unknown, "")})
				if len(p.quic) > 0 {
					per = append(per, pf{"quic_initial", plain(p.quic, "")})
				}
			} else if containsAny(p.l7, "discord", "stun") {
				per = append(per, pf{"discord_ip_discovery", plain(p.discord, "")}, pf{"stun", plain(p.stun, "")})
				if p.anyProto {
					per = append(per, pf{"unknown", plain(p.unknown, "")})
				}
			} else {
				per = append(per, pf{"quic_initial", plain(p.quic, "fake_default_quic")})
			}
			// One instance per position and fake: payload types whose n-th fake
			// is the same share it, so each type keeps its own order of fakes.
			for n := 0; ; n++ {
				type inst struct {
					ref, mod string
					types    []string
				}
				var insts []*inst
				for _, x := range per {
					if n >= len(x.fakes) {
						continue
					}
					f := x.fakes[n]
					builtin := map[string]string{"tls_client_hello": "fake_default_tls", "http_req": "fake_default_http", "quic_initial": "fake_default_quic"}[x.payload]
					ref, err := b.blobRef(f.blob, builtin)
					if err != nil {
						return nil, nil, err
					}
					mod := ""
					if x.payload == "tls_client_hello" && f.modSet && f.mod != "none" {
						if b.isTLS(f.blob) {
							mod = f.mod
						} else {
							notes = append(notes, fmt.Sprintf("tls mod %q skipped on %s, which is not a TLS ClientHello", f.mod, f.blob))
						}
					}
					var found *inst
					for _, i := range insts {
						if i.ref == ref && i.mod == mod {
							found = i
						}
					}
					if found == nil {
						found = &inst{ref: ref, mod: mod}
						insts = append(insts, found)
					}
					found.types = append(found.types, x.payload)
				}
				if len(insts) == 0 {
					break
				}
				for _, i := range insts {
					l := "  --payload=" + strings.Join(i.types, ",") + " --lua-desync=fake:blob=" + i.ref
					if i.mod != "" {
						l += ":tls_mod=" + i.mod
					}
					lines = append(lines, l+common(true))
				}
			}
		case "multisplit", "multidisorder":
			if !tcp {
				return nil, nil, fmt.Errorf("%s on udp", mode)
			}
			pos := p.splitPos
			if pos == "" {
				pos = "2"
			}
			l := "  --payload=" + strings.Join(payloads, ",") + " --lua-desync=" + mode + ":pos=" + pos
			if p.seqovl > 0 {
				if mode == "multidisorder" {
					return nil, nil, fmt.Errorf("seqovl with multidisorder is not handled")
				}
				l += ":seqovl=" + strconv.Itoa(p.seqovl)
				if p.seqovlPat != "" {
					ref, err := b.blobRef(p.seqovlPat, "")
					if err != nil {
						return nil, nil, err
					}
					l += ":seqovl_pattern=" + ref
				}
			}
			lines = append(lines, l+common(false))
		case "fakedsplit":
			if !tcp {
				return nil, nil, fmt.Errorf("%s on udp", mode)
			}
			pos := p.splitPos
			if pos == "" {
				pos = "2"
			}
			// fakedsplit splits once: zapret1 took the first marker of the list.
			pos, _, _ = strings.Cut(pos, ",")
			l := "  --payload=" + strings.Join(payloads, ",") + " --lua-desync=fakedsplit:pos=" + pos
			if p.fdPattern != "" {
				ref, err := b.blobRef(p.fdPattern, "")
				if err != nil {
					return nil, nil, err
				}
				l += ":pattern=" + ref
			}
			lines = append(lines, l+common(true))
		case "syndata":
			// A SYN carrying data (16 zero bytes, zapret's default). It acts on
			// the SYN, before any host name is known, so it only works where the
			// profile is chosen by address: Flowseal uses it on its ipset alone.
			if !tcp || !p.ipset {
				return nil, nil, fmt.Errorf("syndata outside an address profile is not handled")
			}
			lines = append(lines, "  --payload=all --lua-desync=syndata"+common(false))
		case "hostfakesplit":
			if !tcp {
				return nil, nil, fmt.Errorf("%s on udp", mode)
			}
			l := "  --payload=" + strings.Join(payloads, ",") + " --lua-desync=hostfakesplit"
			if p.hfsHost != "" {
				l += ":host=" + p.hfsHost
			}
			if p.hfsMidhost != "" {
				l += ":midhost=" + p.hfsMidhost
			}
			if p.hfsAlt {
				notes = append(notes, "hostfakesplit altorder=1 has no zapret2 equivalent: the default order of parts is used")
			}
			lines = append(lines, l+common(true))
		default:
			return nil, nil, fmt.Errorf("desync mode %q is not handled", mode)
		}
	}
	lines = append(lines, "  --new")
	return lines, notes, nil
}

// plain is a list of fake values with no tls mods; with none, the built-in one.
func plain(vs []string, builtin string) []tlsFake {
	if len(vs) == 0 {
		if builtin == "" {
			return nil
		}
		return []tlsFake{{blob: "!"}}
	}
	out := make([]tlsFake, len(vs))
	for i, v := range vs {
		out[i] = tlsFake{blob: v}
	}
	return out
}

func hasPort(list string, port int) bool {
	for _, r := range strings.Split(list, ",") {
		lo, hi, ok := strings.Cut(r, "-")
		a, err1 := strconv.Atoi(lo)
		b := a
		var err2 error
		if ok {
			b, err2 = strconv.Atoi(hi)
		}
		if err1 == nil && err2 == nil && port >= a && port <= b {
			return true
		}
	}
	return false
}

// PortBat translates one Flowseal .bat. title and rev go into the header.
func PortBat(bat, title, rev string, blobs *Blobs) (*Port, error) {
	blobs.Used = map[string]string{}
	args, err := parseBatCommand(bat)
	if err != nil {
		return nil, err
	}
	var body []string
	var notes []string
	cur := ""
	ported := 0
	for _, toks := range splitProfiles(args) {
		if len(toks) == 0 {
			continue
		}
		p, err := parseProfile(toks)
		if err != nil {
			return nil, err
		}
		sites, why := p.sites()
		if sites == "" {
			// A profile the strategy is built on: without it the preset would be
			// something else under this strategy's name.
			return nil, fmt.Errorf("its profile %q cannot be ported: %s", clip(summary(p)), why)
		}
		lines, n, err := blobs.translate(p)
		if err != nil {
			return nil, fmt.Errorf("profile %q: %w", clip(p.src), err)
		}
		notes = append(notes, n...)
		marker := "#@sites " + sites
		switch sites {
		case "game":
			marker = "#@game"
		case "ipset", "ipset game":
			marker = "#@" + sites
		}
		if marker != cur {
			body = append(body, "", marker)
			cur = marker
		}
		body = append(body, "# Flowseal: "+summary(p))
		body = append(body, lines...)
		ported++
	}
	if ported == 0 {
		return nil, fmt.Errorf("nothing in it could be ported")
	}
	body = append(body, "#@end")

	var files []string
	for f := range blobs.Used {
		files = append(files, f)
	}
	sort.Strings(files)

	var out []string
	out = append(out,
		"# "+title+" — ported from Flowseal's zapret-discord-youtube ("+rev+").",
		"# Generated by scripts/port-flowseal from the zapret1 strategy; do not edit",
		"# by hand, re-run the port. The original strategies are MIT-licensed:",
		"# Copyright (c) 2016-2026 bol-van, Copyright (c) 2024-2026 Flowseal",
		"# (licenses/flowseal.txt in this bundle).",
		"#",
		"# Sections: \"#@sites *\" runs for every chosen site and your own domains,",
		"# \"#@sites youtube\" / \"discord\" only for that service, \"#@game\" (voice)",
		"# only with the game filter on, \"#@ipset\" only with the IP set turned on",
		"# (\"#@ipset game\": and the game filter; ports 1024-65535, as Flowseal's).",
	)
	if len(notes) > 0 {
		out = append(out, "#")
		for _, n := range dedupe(notes) {
			out = append(out, wrapComment("Note: "+n+".", 78)...)
		}
	}
	if len(files) > 0 {
		out = append(out, "")
		for _, f := range files {
			out = append(out, "--blob="+blobs.Used[f]+":@bin/flowseal/"+f)
		}
	}
	out = append(out, body...)
	return &Port{Text: strings.Join(out, "\n") + "\n", Files: files, Notes: dedupe(notes)}, nil
}

// summary is the zapret1 profile without its Flowseal-specific paths and
// exclusions, for the comment above its translation.
func summary(p *fsProfile) string {
	var keep []string
	for _, t := range strings.Fields(p.src) {
		switch {
		case strings.HasPrefix(t, "--hostlist-exclude="), strings.HasPrefix(t, "--ipset-exclude="),
			strings.Contains(t, "-user.txt"):
			continue
		}
		t = strings.ReplaceAll(t, "lists/", "")
		t = strings.ReplaceAll(t, "bin/", "")
		keep = append(keep, t)
	}
	return strings.Join(keep, " ")
}

func dedupe(xs []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, x := range xs {
		if !seen[x] {
			seen[x] = true
			out = append(out, x)
		}
	}
	return out
}

func clip(s string) string {
	if len(s) > 80 {
		return s[:80] + "…"
	}
	return s
}

// wrapComment breaks text into "# " comment lines of at most width columns
// (a word longer than that gets a line of its own).
func wrapComment(text string, width int) []string {
	var out []string
	line := "#"
	for _, w := range strings.Fields(text) {
		if len(line)+1+len(w) > width && line != "#" {
			out = append(out, line)
			line = "#  "
		}
		line += " " + w
	}
	return append(out, line)
}
