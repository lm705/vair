package core

import (
	"bytes"
	"errors"
	"fmt"
	"hash/fnv"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
	"vair/internal/osutil"
	"vair/internal/subscription"
)

// ── Local rule-sets with best-effort upstream refresh ─────────────────────────
//
// sing-box/xray need geo rule-sets to route traffic (RU-bypass: route Russian
// sites direct; RU-blocked: route only blocked-in-RU resources through the VPN).
// Configuring them as `type: remote` pointed at raw.githubusercontent.com made
// sing-box abort with a FATAL the moment GitHub was unreachable — which is the
// norm in Russia, the exact audience for these lists.
//
// Instead every set is shipped as an embedded baseline (extracted to binDir) and
// referenced as a LOCAL file. At connect time we still TRY to pull a fresher copy
// from upstream, but fall back to the local/embedded file whenever that fails, so
// the engine always has a valid file and can never abort over a blocked remote.

type ruRuleSetDef struct {
	file string // local filename under binDir
	url  string // upstream source (best-effort refresh)
}

// countryGeositeSrs maps a bypass country to its upstream sing-geosite file.
// Countries absent here have no domain list (IP-only bypass — currently KZ).
var countryGeositeSrs = map[string]string{
	"ru": "geosite-category-ru.srs",
	"cn": "geosite-cn.srs",
	"ir": "geosite-category-ir.srs",
}

// countryRuleSetDefs returns the local-file + upstream-URL defs for one bypass
// country ("bypass_countries" mode). Local names are geosite-<cc>.srs /
// geoip-<cc>.srs under binDir; embedded baselines guarantee they exist even
// when the upstream (GitHub) is unreachable.
func countryRuleSetDefs(cc string) []ruRuleSetDef {
	var defs []ruRuleSetDef
	if up, ok := countryGeositeSrs[cc]; ok {
		defs = append(defs, ruRuleSetDef{"geosite-" + cc + ".srs",
			"https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/" + up})
	}
	defs = append(defs, ruRuleSetDef{"geoip-" + cc + ".srs",
		"https://raw.githubusercontent.com/SagerNet/sing-geoip/rule-set/geoip-" + cc + ".srs"})
	return defs
}

// refreshCountryRuleSets best-effort updates the rule sets of the given bypass
// countries (same throttle/fallback as every other set).
func refreshCountryRuleSets(ccs []string) {
	var defs []ruRuleSetDef
	for _, cc := range ccs {
		defs = append(defs, countryRuleSetDefs(cc)...)
	}
	refreshRuleSets(defs)
}

// RU-blocked sets (route only resources BLOCKED in Russia through the VPN). srs
// for sing-box, dat (xray geosite/geoip, category "ru-blocked") for xray. Source:
// runetfreedom, auto-updated upstream every ~6h.
var ruBlockedRuleSetDefs = []ruRuleSetDef{
	{"geosite-ru-blocked.srs", "https://raw.githubusercontent.com/runetfreedom/russia-v2ray-rules-dat/release/sing-box/rule-set-geosite/geosite-ru-blocked.srs"},
	{"geoip-ru-blocked.srs", "https://raw.githubusercontent.com/runetfreedom/russia-v2ray-rules-dat/release/sing-box/rule-set-geoip/geoip-ru-blocked.srs"},
	{"geosite-ru-blocked.dat", "https://raw.githubusercontent.com/runetfreedom/russia-blocked-geosite/release/geosite-ru-only.dat"},
	{"geoip-ru-blocked.dat", "https://raw.githubusercontent.com/runetfreedom/russia-blocked-geoip/release/ru-blocked.dat"},
}

const (
	// A local file fresher than this is left as-is (no download attempt).
	ruRuleSetMaxAge = 24 * time.Hour
	// Don't retry a (possibly blocked) download more than this often per file, so
	// a censored network can't add the timeout to back-to-back connects.
	ruRefreshThrottle = 30 * time.Minute
	// Hard cap on each download so a blocked host can't stall the connect.
	ruDownloadTimeout = 8 * time.Second
	// Upper bound on a fetched rule-set/list (the biggest dat is ~6 MB).
	ruDownloadMaxBytes = 32 * 1024 * 1024
)

var (
	ruRefreshMu sync.Mutex
	// ruLastTry is when each list was last asked for, by its file and, for the
	// attempts through a tunnel, tunnelled: a server that is blocked here is
	// likely not blocked there, and one attempt is no reason to skip the other.
	ruLastTry = map[string]time.Time{}
)

// ruRuleSetLocalPath returns the on-disk path of a rule-set file. It resolves
// through ruleSetRoot, not binDir: these files get REWRITTEN by the refresher,
// and binDir may be a read-only package directory.
func ruRuleSetLocalPath(file string) string { return filepath.Join(ruleSetRoot(), file) }

// customBlocklistPathFor is the on-disk cache path for one "through VPN (URL)"
// source, keyed by a hash of the URL so multiple sources don't collide.
func customBlocklistPathFor(url string) string {
	h := fnv.New32a()
	h.Write([]byte(strings.TrimSpace(url)))
	return filepath.Join(ruleSetRoot(), fmt.Sprintf("blocklist-%08x.txt", h.Sum32()))
}

// noRuleSetRoot: until the shell has named a folder (SetBinDir or SetRuleSetDir)
// ruleSetRoot is empty, and a path built from it is relative — the list would be
// downloaded into whatever the working directory is. The refreshers do nothing
// then. The tests run in that state, so they neither go to the network for the
// lists nor leave them in the source tree.

// refreshBlockedRuleSets best-effort updates the RU-blocked sets.
func refreshBlockedRuleSets() { refreshRuleSets(ruBlockedRuleSetDefs) }

// cnBlockedListDefs is the blocked-in-China source ("only_blocked_cn" mode): the
// community GFW list as a plain domain-per-line text file (Loyalsoldier's build
// of gfwlist). Text is enough for BOTH engines — the domains are emitted
// straight into the config (like the custom blocklist), so no extra .dat/.srs
// is needed and the main geosite.dat stays untouched.
var cnBlockedListDefs = []ruRuleSetDef{
	{"gfw.txt", "https://raw.githubusercontent.com/Loyalsoldier/v2ray-rules-dat/release/gfw.txt"},
}

// refreshCnBlockedList best-effort updates the blocked-in-China domain list.
func refreshCnBlockedList() { refreshRuleSets(cnBlockedListDefs) }

// refreshRoutingLists brings the lists the routing mode is built from up to
// date, as far as it can be done, before a configuration reads them. engine is
// the one the configuration is for: the countries' rule sets are sing-box's.
//
// Called before a session's snapshot is handed to a builder (newSession). The
// refresh used to sit beside the code that
// needed each list, and in sing-box's "only blocked" mode that was after the
// rules had been written: the first connection with a new "through VPN" list
// went without it — its sites went out directly, while their names were
// looked up through the tunnel — and the second one had it.
func refreshRoutingLists(engine, mode string, countries, urls []string) {
	switch mode {
	case "only_blocked":
		refreshBlockedRuleSets()
	case "only_blocked_cn":
		refreshCnBlockedList()
	case "only_selected":
	case "bypass_countries":
		if engine == "singbox" {
			refreshCountryRuleSets(countries)
		}
	default:
		return // everything through the VPN: no lists
	}
	refreshCustomBlocklists(urls)
}

// tunnelled marks the attempts through a tunnel in ruLastTry.
const tunnelled = "through the tunnel: "

// refreshRuleSets refreshes the given files from upstream (refreshList).
func refreshRuleSets(defs []ruRuleSetDef) {
	if ruleSetRoot() == "" {
		return // no folder for the lists yet: see noRuleSetRoot
	}
	for _, rs := range defs {
		refreshList(ruRuleSetLocalPath(rs.file), rs.url)
	}
}

// refreshCustomBlocklists refreshes each "through VPN (URL)" list, kept in a
// file of its own.
func refreshCustomBlocklists(urls []string) {
	if ruleSetRoot() == "" {
		return // see noRuleSetRoot
	}
	for _, url := range urls {
		if url = strings.TrimSpace(url); url != "" {
			refreshList(customBlocklistPathFor(url), url)
		}
	}
}

// refreshList brings the copy of a list up to date, unless it is fresh, or was
// asked for less than ruRefreshThrottle ago. What cannot be had now, or should
// not be asked for from the real address, is asked for once there is a tunnel
// (afterSessionUp). The copy there is stays until a good one replaces it. Safe
// to call on every connect — usually returns at once.
func refreshList(path, url string) {
	ruRefreshMu.Lock()
	defer ruRefreshMu.Unlock()
	info, err := os.Stat(path)
	if err == nil && time.Since(info.ModTime()) <= ruRuleSetMaxAge {
		return
	}
	throughVPN := ownTrafficTunnelled()
	if err == nil && !throughVPN {
		// A copy is here: this connection uses it.
		deferList(path, url)
		return
	}
	try := filepath.Base(path)
	if throughVPN {
		try = tunnelled + try
	}
	if last, ok := ruLastTry[try]; ok && time.Since(last) < ruRefreshThrottle {
		// Attempted recently — don't re-stall on a blocked host.
		if !throughVPN {
			deferList(path, url)
		}
		return
	}
	ruLastTry[try] = time.Now()
	name := filepath.Base(path) + " (" + subscription.ForLog(url) + ")"
	data, err := download(ownHTTPClient(ruDownloadTimeout), url)
	if err == nil {
		err = checkList(path, data)
	}
	if err == nil {
		err = osutil.WriteFileDurable(path, data, 0o644)
	}
	if err != nil {
		vlog("warning", "list %s: not updated: %s", name, subscription.ErrText(err))
		if !throughVPN {
			deferList(path, url)
		}
		return
	}
	vlog("info", "list %s: updated (%d bytes)", name, len(data))
}

// checkList refuses what is not a list, whatever the server called it: the page
// a Wi-Fi network shows before it lets anyone in came with a 200, took the
// place of a good list, and the sites in it stopped going through the VPN.
func checkList(path string, data []byte) error {
	start := bytes.TrimSpace(bytes.TrimPrefix(data[:min(len(data), 512)], []byte("\ufeff")))
	switch {
	case len(start) == 0:
		return errors.New("the answer is empty")
	case start[0] == '<':
		return errors.New("the answer is a web page")
	case filepath.Ext(path) == ".srs" && !bytes.HasPrefix(data, []byte("SRS")):
		return errors.New("the answer is not a rule set")
	}
	return nil
}

func download(client *http.Client, url string) ([]byte, error) {
	resp, err := client.Get(url)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("http %d", resp.StatusCode)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, ruDownloadMaxBytes+1))
	if err == nil && len(data) > ruDownloadMaxBytes {
		err = fmt.Errorf("larger than %d MB", ruDownloadMaxBytes>>20)
	}
	return data, err
}
