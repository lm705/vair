package zapret

import (
	"fmt"
	"strings"
)

// Preset sections. A preset is one file of winws2 options, but not every
// profile in it is for the same sites. Some strategies are tuned for one service
// (YouTube's TLS, Discord's media ports) and one is the fallback for the rest;
// the voice and game traffic carries no host name at all. Marker lines say
// which is which. They are comments to the engine — the file stays a preset
// winws2 would read as it is — and to the service they decide which hostlist
// each profile gets:
//
//	(no marker)        every chosen service's list and the user's own domains
//	#@sites *          the same, written out
//	#@sites id [id..]  only the lists of those services, if the user chose them;
//	                   the section is left out when none of them is chosen
//	#@game             no hostlist (the packets have no host name); left out
//	                   unless the user turned the game filter on
//	#@ipset            the chosen IP sets (--ipset) instead of a hostlist: for
//	                   connections made to an address; left out with none chosen
//	#@ipset game       the same, and only with the game filter on too
//	#@list id file..   the section's own hostlists (bundle files) in place of
//	                   the service's, if the user chose service id: a strategy
//	                   carried over from elsewhere with a profile per list of a
//	                   service (Discord's media, its updates), each list keeping
//	                   its own profile, as it does where it comes from
//	#@addr id file..   the same with IP lists (--ipset): the service's profiles
//	                   by address
//	#@end              back to the unmarked part
//
// A marker closes the section before it. The order of the file is kept: zapret
// gives a connection to the first profile that matches, so a service's own
// section goes above the "*" fallback that also lists that service.
const (
	sitesMark = "#@sites"
	listMark  = "#@list"
	addrMark  = "#@addr"
	gameMark  = "#@game"
	ipsetMark = "#@ipset"
	endMark   = "#@end"
)

// Section is one marked part of a preset, still preset text for ParsePreset.
type Section struct {
	// Sites names the services whose lists the section's profiles get. Nil
	// means all of the user's choice — the unmarked part and "#@sites *".
	Sites []string
	// Game marks a game section: no hostlist, only with the game filter on.
	// With IPSet it means the game filter is needed as well.
	Game bool
	// IPSet marks an IP-set section: the chosen IP sets instead of a hostlist.
	IPSet bool
	// Lists are a "#@list"/"#@addr" section's own files (Sites is its one
	// service); Addr says they are IP lists.
	Lists []string
	Addr  bool
	Text  []byte
}

// PresetSections splits a preset at its markers. Sections keep the file's
// order; one that holds only comments is kept too (it has no options, and the
// planner skips it). A malformed marker is an error rather than a guess: it
// would decide which sites a strategy touches.
func PresetSections(data []byte) ([]Section, error) {
	var out []Section
	cur := Section{}
	var text strings.Builder
	flush := func() {
		cur.Text = []byte(text.String())
		out = append(out, cur)
		text.Reset()
	}
	for i, line := range strings.Split(string(data), "\n") {
		trim := strings.TrimSpace(line)
		switch {
		case trim == gameMark:
			flush()
			cur = Section{Game: true}
			continue
		case trim == ipsetMark || trim == ipsetMark+" game":
			flush()
			cur = Section{IPSet: true, Game: trim != ipsetMark}
			continue
		case trim == endMark:
			flush()
			cur = Section{}
			continue
		case hasMark(trim, listMark) || hasMark(trim, addrMark):
			f := strings.Fields(trim)
			if len(f) < 3 {
				return nil, fmt.Errorf("preset line %d: %s needs a service and its lists", i+1, f[0])
			}
			if !idRE.MatchString(f[1]) {
				return nil, fmt.Errorf("preset line %d: %q is not a service id", i+1, clip(f[1]))
			}
			flush()
			cur = Section{Sites: []string{f[1]}, Addr: f[0] == addrMark}
			for _, file := range f[2:] {
				rel, err := BundleRel(file)
				if err != nil {
					return nil, fmt.Errorf("preset line %d: %w", i+1, err)
				}
				cur.Lists = append(cur.Lists, rel)
			}
			continue
		case hasMark(trim, sitesMark):
			ids := strings.Fields(strings.TrimPrefix(trim, sitesMark))
			if len(ids) == 0 {
				return nil, fmt.Errorf("preset line %d: %s names no service (use * for all)", i+1, sitesMark)
			}
			flush()
			cur = Section{}
			if !(len(ids) == 1 && ids[0] == "*") {
				for _, id := range ids {
					if id == "*" || !idRE.MatchString(id) {
						return nil, fmt.Errorf("preset line %d: %q is not a service id", i+1, clip(id))
					}
				}
				cur.Sites = ids
			}
			continue
		case strings.HasPrefix(trim, "#@"):
			// A marker this build does not know. Running its profiles as if
			// unmarked could apply them to sites they were not written for.
			return nil, fmt.Errorf("preset line %d: unknown marker %q", i+1, clip(trim))
		}
		text.WriteString(line)
		text.WriteByte('\n')
	}
	flush()
	return out, nil
}

// hasMark: the line is marker m, alone or followed by its arguments.
func hasMark(line, m string) bool {
	return line == m || strings.HasPrefix(line, m+" ") || strings.HasPrefix(line, m+"\t")
}

// HasGameSection reports whether a preset carries a game section with at least
// one option in it — what the manifest's "game" flag says of a preset.
func HasGameSection(data []byte) bool {
	secs, err := PresetSections(data)
	if err != nil {
		return false
	}
	for _, s := range secs {
		if toks, err := tokenizePreset(string(s.Text)); s.Game && !s.IPSet && err == nil && len(toks) > 0 {
			return true
		}
	}
	return false
}

// HasIPSetSection reports whether a preset has profiles for the IP sets — what
// the manifest's "ipset" flag says of a preset.
func HasIPSetSection(data []byte) bool {
	secs, err := PresetSections(data)
	if err != nil {
		return false
	}
	for _, s := range secs {
		if toks, err := tokenizePreset(string(s.Text)); s.IPSet && err == nil && len(toks) > 0 {
			return true
		}
	}
	return false
}

// PresetServices lists the service ids the preset's "#@sites" lines name, in
// first-seen order — for the bundle builder, which checks they exist.
func PresetServices(data []byte) ([]string, error) {
	secs, err := PresetSections(data)
	if err != nil {
		return nil, err
	}
	seen := map[string]bool{}
	var out []string
	for _, s := range secs {
		for _, id := range s.Sites {
			if !seen[id] {
				seen[id] = true
				out = append(out, id)
			}
		}
	}
	return out, nil
}

// Selection is the user's choice, resolved to the files the engine reads.
type Selection struct {
	// Services are the chosen services, each with its bundle hostlist.
	Services []ServiceList
	// Own is the runtime hostlist of the user's own domains, "" for none.
	Own string
	// Subnets are the chosen IP sets, each with its bundle file.
	Subnets []ServiceList
	// Game is the game filter.
	Game bool
}

// ServiceList is one chosen service and its hostlist file.
type ServiceList struct {
	ID   string
	File string
}

// Group is a run of profiles that share one hostlist rule.
type Group struct {
	// Args are gated preset options (ParsePreset output).
	Args []string
	// Hostlists go into every profile of the group; nil for a game group.
	Hostlists []string
	// Ipsets go into every profile of an IP-set group, in place of hostlists.
	Ipsets []string
	// ByHandshake: the group's packets reach the engine by their handshake's
	// shape, which the service captures itself (the UDP VPN servers: see
	// CaptureFilter and the Linux nft rules), not by the ports the group filters
	// on — those stay out of the capture by port (PlanCapturePorts).
	ByHandshake bool
}

// Plan is a preset resolved against a selection: the blobs it loads and its
// profile groups in the file's order.
type Plan struct {
	// Blobs are the preset's --blob options, from every section — a blob is
	// a global of the engine, and a profile may use one declared elsewhere.
	Blobs []string
	// Globals are the engine-wide options a preset sets (engineGlobals), from
	// every section: like a blob, one holds for the whole run, not a profile,
	// so it goes in front of the profiles and a section of them alone is no
	// profile.
	Globals []string
	Groups  []Group
	// Lua are the bundle's Lua files loaded after StandardLua (VairLua, when
	// the staged bundle has it). Bundle-relative; the service decides them,
	// never a preset.
	Lua []string
}

// PlanPreset gates a preset and decides, section by section, what each
// profile applies to. It fails when nothing of the user's choice would be
// covered — the caller refuses an empty choice before this, so an error here
// means the preset has no profile for the services chosen.
func PlanPreset(data []byte, sel Selection) (Plan, error) {
	secs, err := PresetSections(data)
	if err != nil {
		return Plan{}, err
	}
	all := make([]string, 0, len(sel.Services)+1)
	byID := map[string]string{}
	for _, s := range sel.Services {
		all = appendOnce(all, s.File)
		byID[s.ID] = s.File
	}
	if sel.Own != "" {
		all = appendOnce(all, sel.Own)
	}

	var p Plan
	sites := 0
	for _, s := range secs {
		if toks, err := tokenizePreset(string(s.Text)); err == nil && len(toks) == 0 {
			continue // only comments
		}
		args, err := ParsePreset(s.Text)
		if err != nil {
			return Plan{}, err
		}
		var body []string
		for _, a := range args {
			if strings.HasPrefix(a, "--blob=") {
				p.Blobs = appendOnce(p.Blobs, a)
				continue
			}
			if name, _, _ := strings.Cut(a, "="); engineGlobals[name] {
				p.Globals = appendOnce(p.Globals, a)
				continue
			}
			body = append(body, a)
		}
		if len(body) == 0 {
			continue // a section of blobs and globals only
		}
		switch {
		case s.Lists != nil:
			if _, ok := byID[s.Sites[0]]; ok {
				g := Group{Args: body}
				if s.Addr {
					g.Ipsets = s.Lists
				} else {
					g.Hostlists = s.Lists
				}
				p.Groups = append(p.Groups, g)
				sites++
			}
		case s.IPSet:
			var sets []string
			for _, n := range sel.Subnets {
				sets = appendOnce(sets, n.File)
			}
			if len(sets) > 0 && (!s.Game || sel.Game) {
				p.Groups = append(p.Groups, Group{Args: body, Ipsets: sets})
				sites++
			}
		case s.Game:
			if sel.Game {
				p.Groups = append(p.Groups, Group{Args: body})
			}
		case s.Sites == nil:
			if len(all) > 0 {
				p.Groups = append(p.Groups, Group{Args: body, Hostlists: all})
				sites++
			}
		default:
			var lists []string
			for _, id := range s.Sites {
				if f, ok := byID[id]; ok {
					lists = appendOnce(lists, f)
				}
			}
			if len(lists) > 0 {
				p.Groups = append(p.Groups, Group{Args: body, Hostlists: lists})
				sites++
			}
		}
	}
	if sites == 0 {
		return Plan{}, fmt.Errorf("the preset has no profile for the chosen sites")
	}
	return p, nil
}

func appendOnce(xs []string, x string) []string {
	for _, y := range xs {
		if y == x {
			return xs
		}
	}
	return append(xs, x)
}

// engineGlobals are the options of both engines that hold for the whole run
// (conntrack, the IP cache, payload discovery), which a preset may set — Zapret
// GUI's strategies keep the hostname of each address (--ipcache-hostname), so a
// profile for a site also takes the packets to that address that carry no name,
// the SYN a syndata answers among them.
var engineGlobals = set("--ctrack-disable", "--ctrack-timeouts", "--ipcache-lifetime", "--ipcache-hostname", "--payload-disable", "--reasm-disable")

// Built-in blobs every engine run has without a --blob: the stock templates,
// and reasm_data — the handshake being sent, reassembled, which blob() reads
// off the desync context (a fake of the real ClientHello under another name,
// with tls_mod).
var builtinBlobs = set("fake_default_tls", "fake_default_http", "fake_default_quic", "reasm_data")

// blobArgs are the --lua-desync arguments that name a blob to read.
var blobArgs = set("blob", "pattern", "seqovl_pattern", "fallback")

// blobReaders are the desync functions whose blob arguments read a blob; a
// function such as tls_client_hello_clone uses "blob" for the name it writes.
var blobReaders = set("fake", "multisplit", "multidisorder", "multidisorder_legacy", "fakedsplit", "fakeddisorder", "hostfakesplit", "hostfakesplit_multi", "syndata", "tcpseg", "oob")

// vairLuaFuncs are the desync functions lua/vair.lua (VairLua) defines.
var vairLuaFuncs = set("hostfakesplit_multi")

// CallsVairLua returns a desync function of lua/vair.lua the preset calls, or
// "" — for the bundle builder, which then requires the file.
func CallsVairLua(data []byte) string {
	toks, err := tokenizeSections(data)
	if err != nil {
		return ""
	}
	for _, t := range toks {
		if v, ok := strings.CutPrefix(t, "--lua-desync="); ok {
			if fn, _, _ := strings.Cut(v, ":"); vairLuaFuncs[fn] {
				return fn
			}
		}
	}
	return ""
}

// CheckBlobRefs reports a --lua-desync that reads a blob the preset neither
// declares nor gets built in. The engine would start and then fail on the
// first packet the profile takes, so the bundle builder refuses it instead.
// Hex literals and "%var"/"#var" references are not checked.
func CheckBlobRefs(data []byte) error {
	toks, err := tokenizeSections(data)
	if err != nil {
		return err
	}
	declared := map[string]bool{}
	for _, t := range toks {
		if v, ok := strings.CutPrefix(t, "--blob="); ok {
			name, _, _ := strings.Cut(v, ":")
			declared[name] = true
		}
	}
	for _, t := range toks {
		v, ok := strings.CutPrefix(t, "--lua-desync=")
		if !ok {
			continue
		}
		parts := strings.Split(v, ":")
		if !blobReaders[parts[0]] {
			continue
		}
		for _, arg := range parts[1:] {
			k, val, ok := strings.Cut(arg, "=")
			if !ok || !blobArgs[k] || val == "" {
				continue
			}
			if strings.HasPrefix(val, "0x") || strings.HasPrefix(val, "0X") || strings.HasPrefix(val, "%") || strings.HasPrefix(val, "#") {
				continue
			}
			if !declared[val] && !builtinBlobs[val] {
				return fmt.Errorf("%s reads blob %q, which the preset does not declare with --blob", parts[0], clip(val))
			}
		}
	}
	return nil
}

// tokenizeSections is every option of every section, markers dropped.
func tokenizeSections(data []byte) ([]string, error) {
	secs, err := PresetSections(data)
	if err != nil {
		return nil, err
	}
	var out []string
	for _, s := range secs {
		toks, err := tokenizePreset(string(s.Text))
		if err != nil {
			return nil, err
		}
		out = append(out, toks...)
	}
	return out, nil
}

// UsesTCPTimestamps reports whether built engine arguments fool with the TCP
// timestamp (a --lua-desync with tcp_ts=). Such a fake only works on a machine
// with TCP timestamps on; tcp_ts_up, which merely moves the option, does not
// count.
func UsesTCPTimestamps(args []string) bool {
	for _, a := range args {
		if v, ok := strings.CutPrefix(a, "--lua-desync="); ok {
			for _, p := range strings.Split(v, ":")[1:] {
				if strings.HasPrefix(p, "tcp_ts=") {
					return true
				}
			}
		}
	}
	return false
}
