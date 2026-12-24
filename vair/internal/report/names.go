package report

import (
	"net/netip"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Host names and addresses in running text: which run of characters is one, and
// where it ends. Written to be wrong in one direction only — a word taken for a
// site costs the reader a word, a site taken for a word costs the user.

var (
	// reRun is a run of words with dots between them, in any script: a host
	// name, a file, a version or an identifier. hostIn tells which.
	reRun = regexp.MustCompile(`[\p{L}\p{N}_-]+(?:\.[\p{L}\p{N}_-]+)+`)
	// reDigits is a run of numbers with dots between them.
	reDigits = regexp.MustCompile(`\d+(?:\.\d+)+`)
	// reColons is what an IPv6 address is made of. netip has the last word.
	reColons = regexp.MustCompile(`(?i)[0-9a-f]{0,4}(?::[0-9a-f]{0,4}){2,8}`)
	// rePathAfter is a port and what follows it, straight after a host.
	rePathAfter = regexp.MustCompile(`^(:\d{1,5})?([/?#]` + inURL + `*)`)
	rePrefixLen = regexp.MustCompile(`^/\d{1,3}$`)
)

// inURL is one character of an address in a text or in JSON, where & < and >
// are written \u0026 and the like.
const inURL = `(?:[^\s"'<>\\]|\\u00[0-9a-f]{2})`

// hostIn is how much of a run of words with dots between them is a host name,
// counted from its start, and whether its ending is one that exists; 0 when it
// is none. inPath: the run is a part of a file's path.
func hostIn(x string, inPath bool) (n int, known bool) {
	first := x[:strings.IndexByte(x, '.')]
	for end := len(x); ; {
		dot := strings.LastIndexByte(x[:end], '.')
		if dot < 0 {
			return 0, false
		}
		last := strings.ToLower(x[dot+1 : end])
		if reportFileExt[last] && (inPath || !topLevel[last] || first == "README" || strings.HasPrefix(strings.ToLower(first), "vair")) {
			return 0, false
		}
		if strings.HasPrefix(last, "xn--") {
			return end, true
		}
		word := leadingLetters(x[dot+1 : end])
		tld, whole := strings.ToLower(word), len(word) == end-dot-1
		name := x[:dot+1+len(word)]
		switch {
		case utf8.RuneCountInString(word) < 2 || len(word) > 63:
		case topLevel[tld]:
			return len(name), true
		case word[0] >= utf8.RuneSelf:
			// Russian text without a space after the full stop.
		case !whole && x[dot+1+len(word)] != '-':
		case strings.ToLower(name) == name:
			return len(name), false
		case !whole:
		case identifier(name):
			return 0, false
		default:
			return len(name), false
		}
		end = dot
	}
}

// identifier reports whether a name with capitals and an unknown ending is a
// program's rather than a host's: core.StartDPIPick, Microsoft.Windows.Shell.
func identifier(name string) bool {
	parts := strings.Split(name, ".")
	switch parts[0] {
	case "Microsoft", "Windows", "System":
		return true
	}
	r, _ := utf8.DecodeRuneInString(parts[len(parts)-1])
	return len(parts) == 2 && unicode.IsUpper(r) && strings.ToLower(parts[0]) == parts[0]
}

// leadingLetters is the letters s begins with, all Latin or all not.
func leadingLetters(s string) string {
	for i, r := range s {
		if !unicode.IsLetter(r) || (r < utf8.RuneSelf) != (s[0] < utf8.RuneSelf) {
			return s[:i]
		}
	}
	return s
}

// escapeEnd is how much of s[at:] belongs to an escape in JSON that a run of
// letters begins with: the n of "\nexample.com".
func escapeEnd(s string, at, end int) int {
	slashes := 0
	for at-slashes > 0 && s[at-slashes-1] == '\\' {
		slashes++
	}
	switch {
	case slashes%2 == 0:
		return 0
	case s[at] == 'u' && end-at > 5:
		return 5
	case strings.IndexByte("nrtbf", s[at]) >= 0:
		return 1
	}
	return 0
}

// names replaces the host names in s, with the path after each.
func (m *reportMasker) names(s string, extra ...map[string]bool) string {
	var b strings.Builder
	done := 0
	for _, loc := range reRun.FindAllStringIndex(s, -1) {
		at, end := loc[0], loc[1]
		if at < done {
			continue
		}
		at += escapeEnd(s, at, end)
		for at < end && (s[at] == '-' || s[at] == '.') {
			at++
		}
		x := s[at:end]
		if strings.IndexByte(x, '.') < 0 {
			continue
		}
		token, n, known := m.server(x)
		if n == 0 {
			slash := at > 0 && (s[at-1] == '/' || s[at-1] == '\\') && (at < 2 || s[at-2] != s[at-1] || s[at-1] == '\\')
			if n, known = hostIn(x, slash); n == 0 {
				continue
			}
			host := strings.ToLower(x[:n])
			kept := m.keep[host]
			for _, k := range extra {
				kept = kept || k[host]
			}
			if kept {
				continue
			}
			token = m.token("site", host)
		}
		b.WriteString(s[done:at] + token)
		done = at + n
		if known && done == end {
			done += hidePath(&b, s[done:])
		}
	}
	return b.String() + s[done:]
}

// server is the token of the VPN server x names, with how much of x it is. A
// name under the server's own keeps showing that it is.
func (m *reportMasker) server(x string) (token string, n int, known bool) {
	low := strings.ToLower(x)
	if len(low) != len(x) {
		return "", 0, false
	}
	for _, h := range m.servers {
		i := strings.Index(low, h)
		if i < 0 {
			continue
		}
		if after := low[i+len(h):]; after != "" && after[0] != '.' && after[0] != '-' && after[0] != '_' {
			continue
		}
		token = m.serverTokens[h]
		if i > 0 {
			token = "‹sub›." + token
		}
		return token, i + len(h), true
	}
	return "", 0, false
}

// hidePath writes the port that follows a masked host and, instead of the path
// after it, a token; it returns how much of rest that was.
func hidePath(b *strings.Builder, rest string) int {
	sm := rePathAfter.FindStringSubmatch(rest)
	if sm == nil || reportPlainPaths[sm[2]] || rePrefixLen.MatchString(sm[2]) {
		return 0
	}
	b.WriteString(sm[1] + "/‹path›")
	return len(sm[0])
}

// addresses4 replaces the public IPv4 addresses in s.
func (m *reportMasker) addresses4(s string) string {
	var b strings.Builder
	done := 0
	for _, loc := range reDigits.FindAllStringIndex(s, -1) {
		at, end := loc[0], loc[1]
		if at < done {
			continue
		}
		groups := strings.Split(s[at:end], ".")
		if len(groups) == 5 { // address.port, as some tools write it
			end -= len(groups[4]) + 1
		}
		if v := at > 0 && (s[at-1] == 'v' || s[at-1] == 'V'); v && (at < 2 || !isLetter(s[at-2])) {
			continue // a version
		}
		a, err := netip.ParseAddr(s[at:end])
		if err != nil || !reportPublic(a) || reportKnownResolver(a) {
			continue
		}
		b.WriteString(s[done:at] + m.token("ip", a.String()))
		done = end
		if len(groups) == 4 {
			done += hidePath(&b, s[done:])
		}
	}
	return b.String() + s[done:]
}

func isLetter(c byte) bool { return c|0x20 >= 'a' && c|0x20 <= 'z' }

// addresses6 replaces the IPv6 addresses and prefixes in s that say whose they
// are.
func (m *reportMasker) addresses6(s string) string {
	var b strings.Builder
	done := 0
	for _, loc := range reColons.FindAllStringIndex(s, -1) {
		at, end := loc[0], loc[1]
		if at > 0 && isLetter(s[at-1]) && (s[at] == ':' || !strings.ContainsAny(s[at:end], "0123456789")) {
			continue // std::bad_alloc
		}
		var a netip.Addr
		err := error(nil)
		for {
			// "2a02::1: no answer" — the last colon is the sentence's.
			if a, err = netip.ParseAddr(s[at:end]); err == nil || end <= at+2 || s[end-1] != ':' {
				break
			}
			end--
		}
		if err != nil || !a.Is6() || a.Is4In6() || reportKnownResolver(a) || genericPrefix(a) {
			continue
		}
		kind := ""
		switch {
		case reportPublic(a):
			kind = "ip6"
		case !reportPrivateID(a):
			continue
		// A home network's unique-local prefix is drawn at random and kept
		// for good, and a link-local address can carry the adapter's
		// hardware address: either names the network or the machine as
		// well as a MAC address would, which the report leaves out.
		case a.IsLinkLocalUnicast():
			kind = "ll6"
		default:
			kind = "ula"
		}
		b.WriteString(s[done:at] + m.token(kind, a.String()))
		done = end
	}
	return b.String() + s[done:]
}

// genericPrefix is the start of a range everyone has: 2000::/3, fe80::/64, the
// halves of the default route, NAT64's.
func genericPrefix(a netip.Addr) bool {
	return netip.PrefixFrom(a, 16).Masked().Addr() == a || a == netip.MustParseAddr("64:ff9b::")
}

// topLevel are the endings of host names: every country's, the common others,
// and those of private networks.
var topLevel = func() map[string]bool {
	m := map[string]bool{}
	for _, t := range strings.Fields(`
ac ad ae af ag ai al am ao aq ar as at au aw ax az ba bb bd be bf bg bh bi bj bm bn bo br bs bt bv bw by bz
ca cc cd cf cg ch ci ck cl cm cn co cr cu cv cw cx cy cz de dj dk dm do dz ec ee eg er es et eu fi fj fk fm fo fr
ga gb gd ge gf gg gh gi gl gm gn gp gq gr gs gt gu gw gy hk hm hn hr ht hu id ie il im in io iq ir is it
je jm jo jp ke kg kh ki km kn kp kr kw ky kz la lb lc li lk lr ls lt lu lv ly ma mc md me mg mh mk ml mm mn mo mp mq mr ms mt mu mv mw mx my mz
na nc ne nf ng ni nl no np nr nu nz om pa pe pf pg ph pk pl pm pn pr ps pt pw py qa re ro rs ru rw
sa sb sc sd se sg sh si sj sk sl sm sn so sr ss st su sv sx sy sz tc td tf tg th tj tk tl tm tn to tr tt tv tw tz
ua ug uk us uy uz va vc ve vg vi vn vu wf ws ye yt za zm zw
com net org info biz name pro mobi asia tel travel jobs cat coop aero museum post xxx int edu gov mil arpa
app dev page web site online store shop shopping tech website space fun host hosting press cloud top xyz club vip win bid loan men work works
live life world today news media blog email link click help support services solutions agency company business digital group team network
systems software tools technology computer directory download downloads games game bet casino poker porn sex adult cam cams chat dating love
social community video movie film tube stream audio music radio photo photos pictures gallery art design graphics ink studio
bank finance financial money cash credit insurance investments trading exchange market markets marketing sale deals discount
academy education school university college courses training study science institute health healthcare clinic dental doctor hospital care
house homes land estate property apartments rent rentals build builders construction garden kitchen furniture
auto car cars bike taxi flights holiday vacations tours cruises hotel hotels restaurant cafe coffee pizza bar beer wine pub food recipes
city town moscow tatar london paris berlin hamburg koeln bayern wien tokyo osaka nyc vegas boston miami quebec amsterdam istanbul africa
law legal lawyer attorney tax accountant consulting engineering energy green solar farm fish pet dog horse
expert guru ninja rocks cool wtf lol sucks gay lgbt fyi icu cyou buzz monster quest mom baby bond sbs cfd beauty hair skin makeup lat autos boats yachts motorcycles
run zone center foundation international global earth limited ltd llc inc gmbh plus one red blue black pink gold ooo best review reviews report
fan fans fit fitness gives gift gifts toys clothing fashion jewelry shoes watch vote voto wiki tips cards contact events party show theater tickets
google goog youtube gmail android chrome apple icloud microsoft azure windows bing office skype xbox amazon aws netflix yandex sony samsung nokia
zip mov foo day new how prof phd dad ing meme boo rsvp nexus prime zero channel
lan local localdomain home internal intranet corp private localhost test example invalid onion i2p
рф бел укр срб мкд мон бг ею қаз рус москва онлайн сайт орг ком дети католик հայ გე
中国 中國 香港 台灣 台湾 新加坡 公司 网络 網路 网址 网站 在线 中文网 商城 我爱你 集团 한국 닷컴 みんな コム भारत ไทย ایران پاکستان امارات السعودية مصر قطر المغرب موقع شبكة
`) {
		m[t] = true
	}
	return m
}()
