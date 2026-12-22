// Package report makes the diagnostics report: a zip the user sends when
// something does not work. It reads the machine itself and learns about the
// program from a Snapshot, which core takes; the files hold no credentials, no
// public addresses and no names of sites (mask.go, configs.go).
package report

import (
	"archive/zip"
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"time"

	"vair/helper/api"

	"vair/internal/leakcheck"
	"vair/internal/logbuf"
	"vair/internal/tunclient"
)

// The diagnostics report. One button gathers what a diagnosis needs into a
// zip on the desktop, and the user sends it — nothing is sent from here. It
// began as the testers' report of the 3.0.0 test builds; every build has it
// now (Settings → System → Logs, and the connection bar after a failed
// connect), and a test build still has its own button in the inspector.
//
// It was made a release feature by an issue that took a dozen rounds of
// screenshots: the program on the user's machine that was in the way — another
// VPN client, still running — was one the user did not know they had, and
// every fact about the machine had to be asked for, one command at a time.
// What those rounds asked for is what this collects.
//
// What it holds, and what it leaves out:
//   - report.txt: versions (Vair, helper, engines, the DPI sets), the system,
//     how this copy runs, and what the user wrote about the problem;
//   - vair.txt: what Vair holds now — the connection, the blocks, the last leak
//     check, the engines on disk with their checksums;
//   - system.txt: what on the machine can stand in a tunnel's way — IPv6
//     turned off, the security products, other VPN clients and network
//     filters, running or installed, the firewall rules for Vair's programs,
//     and, from the service, what other programs put into the traffic
//     filtering (WFP's sublayers, providers and callouts; nftables' chains);
//   - network.txt: the adapters (the VPN ones left behind too, with their
//     drivers), the default routes and who owns them, the DNS servers, the
//     system proxy, the DNS policy rules, Windows' and the browsers' own DNS
//     settings (smart multi-homed resolution, encrypted DNS, secure DNS);
//   - checks.txt: when the user leaves the checks on, what the network does
//     at the moment of saving — the system's resolver and how fast, DNS
//     straight to public servers, connections without a name, the check
//     address by each path step by step, the clock (checks.go);
//   - events.txt (Windows): the event log's records of the last 30 days that
//     name Vair's programs, service or drivers — crashes, hangs, the service
//     manager's and driver loading's failures, Defender's detections;
//   - settings.json: the settings, with passwords, keys, tokens and login
//     names replaced;
//   - session.json: what the connection runs with — the session panel's rows;
//   - engines/last-*.json: the configs Vair last gave the engines, every key
//     and password hidden (configs.go says how);
//   - dpi.json: the DPI bypass's state and the last results of both pickers;
//   - vair.log: the end of Vair's own log, when the user leaves it in — the
//     log file when "Save logs to a file" is on, otherwise this launch's log
//     from memory, which the file says on its first line;
//   - helper.log: with it, the end of the service's log, as the service sends
//     it — without the lines about other accounts (helper diag.go).
// Not collected at all: hardware (MAC) addresses, Wi-Fi network names, the
// computer's name, the list of running programs beyond the known network ones.
// In every file the public IP addresses, the host names of the VPN servers
// (the connected one and those of the open tab) and the names of sites are
// replaced with tokens, the same token for the same value, so the lines can
// still be followed; what follows the host in an address (a subscription's
// token, a private DNS service's account) is hidden; and the user's home
// folder is written as such. The log
// names the address of every connection — a list of the sites visited — so a
// site's name stays only where it is Vair's own (its updates, its checks); the
// picker's test sites are named only in its results (dpi.json), where they are
// what the picker opened, and masked everywhere else, where the same name would
// be a visit.

// Input is what the user adds in the report dialog.
type Input struct {
	Note    string `json:"note"`
	WithLog bool   `json:"with_log"`
	// Checks runs the network checks of checks.txt before saving.
	Checks bool `json:"checks"`
}

// Snapshot is what the program itself has to say, taken by core for each
// report. The report reads the machine on its own, and the program only here.
type Snapshot struct {
	Version string // of Vair
	Build   string // how this copy was installed
	Helper  string // the state of the Vair service, as the settings show it
	Xray    string // the engines' versions, "" while unknown
	Singbox string
	DPISets string // the version of the DPI bypass's lists and strategies

	Settings  any    // the settings, whole: the report hides what is secret
	Language  string // the interface's
	LogToFile bool
	LogFile   string        // where the log file is, written out to the last line
	LogLines  []logbuf.Line // this launch's log, for when there is no file

	Connection      Connection
	Session         any // the session panel's rows
	KillSwitchTUN   bool
	KillSwitchProxy bool
	PersistentBlock bool
	BlockGap        string // why a block that should stand does not, "" when it does
	Leak            leakcheck.Result

	DPI       map[string]any // the DPI bypass's state and the pickers' results
	DPIChecks []string       // the addresses the pickers open: public, kept by name in their results

	Configs  []EngineConfig // what the engines were last started with
	Engines  []string       // the programs the engines are run from, by path
	Servers  []string       // the VPN servers' host names, to be masked
	CheckURL string         // what the live connection is checked with
	// Paths are the ways the check address is asked for besides the system's.
	Paths []Path
}

// EngineConfig is a configuration an engine was started with, as it was: the
// report hides what is secret.
type EngineConfig struct {
	Name string // "singbox-tun"
	At   time.Time
	JSON []byte
}

// Connection is the connection as it stands.
type Connection struct {
	Status      string // "idle", "connected", …
	Mode        string // "tun" or "proxy"
	Name        string // the configuration's
	Chain       []string
	Adapter     string // the tunnel's
	SystemProxy bool   // the system proxy points at this session
	HTTPPort    int
	Started     time.Time
	Silent      bool // the server has stopped answering
	Error       string
	Blocked     bool // traffic is held with nothing connected
}

func (c Connection) up() bool  { return c.Status == "connected" }
func (c Connection) tun() bool { return c.up() && c.Mode == "tun" }

// Path is a local proxy the check address is asked for through.
type Path struct {
	Name      string
	Transport *http.Transport
}

// reportLogLines is how much of the end of the log goes in.
const reportLogLines = 5000

// reportServiceFn is reportService; a test leaves the machine's service alone.
var reportServiceFn = reportService

// reportChecksFn is reportChecks; a test sends nothing anywhere.
var reportChecksFn = reportChecks

// Write writes the report into dir and returns where. take is asked
// twice: before the checks and, for everything else, after them.
func Write(dir string, in Input, take func() Snapshot) (string, error) {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return "", err
	}
	path := filepath.Join(dir, "vair-report-"+time.Now().Format("20060102-150405")+".zip")
	f, err := os.OpenFile(path, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return "", err
	}
	zw := zip.NewWriter(f)

	// The checks first, side by side with nothing else: what they measure is
	// the network as it is, not as it is while the report reads the machine.
	now := take()
	servers, checks := now.Servers, ""
	if in.Checks {
		checks = reportChecksFn(now)
		now = take()
		servers = append(servers, now.Servers...)
	}
	m := newReportMasker(servers)

	var errs []error
	add := func(name string, data []byte) {
		w, err := zw.Create(name)
		if err == nil {
			_, err = w.Write(data)
		}
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", name, err))
		}
	}
	addJSON := func(name string, v any, keep ...map[string]bool) {
		b, err := json.MarshalIndent(v, "", "  ")
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", name, err))
			return
		}
		add(name, []byte(m.textKeeping(string(b), keep...)))
	}

	svc, svcWhy := reportServiceFn()
	localWFP, localWhy := reportLocalWFP(svc)

	add("report.txt", []byte(m.text(reportSummary(in, now))))
	add("vair.txt", []byte(m.text(reportState(now))))
	add("system.txt", []byte(m.text(reportSystem(now)+reportFiltering(svc, svcWhy, localWFP, localWhy))))
	add("network.txt", []byte(m.text(reportNetwork(now))))
	if checks != "" {
		add("checks.txt", []byte(m.text(checks)))
	}
	if ev := reportEvents(); ev != "" {
		add("events.txt", []byte(m.text(ev)))
	}
	addJSON("settings.json", redactedSettings(now.Settings))
	addJSON("session.json", localTimes(now.Session))
	for _, c := range now.Configs {
		addJSON("engines/last-"+c.Name+".json", reportConfig(c))
	}
	addJSON("dpi.json", localTimes(now.DPI), reportCheckHosts(now.DPIChecks))
	if in.WithLog {
		add("vair.log", []byte(m.text(reportLog(now))))
		if h := reportHelperLog(svc, svcWhy); h != "" {
			add("helper.log", []byte(m.text(h)))
		}
	}

	if err := zw.Close(); err != nil {
		errs = append(errs, err)
	}
	if err := f.Close(); err != nil {
		errs = append(errs, err)
	}
	if len(errs) > 0 {
		os.Remove(path)
		return "", errors.Join(errs...)
	}
	return path, nil
}

// unixTime matches the names of fields that hold a moment.
var unixTime = regexp.MustCompile(`(?i)(^|_)(since|checked|finished|started|at|time)$`)

// localTimes is v as JSON sees it, its moments written the way the rest of the
// report writes them: in this computer's time, without saying which that is. A
// count of seconds since 1970 next to them would.
func localTimes(v any) any {
	b, err := json.Marshal(v)
	if err != nil {
		return v
	}
	var out any
	if json.Unmarshal(b, &out) != nil {
		return v
	}
	var walk func(v any) any
	walk = func(v any) any {
		switch x := v.(type) {
		case []any:
			for i := range x {
				x[i] = walk(x[i])
			}
		case map[string]any:
			for k, e := range x {
				n, ok := e.(float64)
				switch {
				case !ok || !unixTime.MatchString(k):
					x[k] = walk(e)
				case n > 1e12:
					x[k] = time.UnixMilli(int64(n)).Format("2006-01-02 15:04:05")
				case n > 1e9:
					x[k] = time.Unix(int64(n), 0).Format("2006-01-02 15:04:05")
				}
			}
		}
		return v
	}
	return walk(out)
}

// reportSummary is report.txt: who, what, where, and the tester's words.
func reportSummary(in Input, now Snapshot) string {
	var b strings.Builder
	line := func(k, v string) {
		if v == "" {
			v = "—"
		}
		fmt.Fprintf(&b, "%-18s %s\n", k+":", v)
	}
	line("Made", time.Now().Format("2006-01-02 15:04:05"))
	line("Vair", now.Version)
	line("Build", now.Build)
	line("System", reportOS()+" ("+runtime.GOOS+"/"+runtime.GOARCH+")")
	line("Helper", reportHelper(now.Helper))
	line("Helper protocol", fmt.Sprint(api.ProtocolVersion))
	line("xray", now.Xray)
	line("sing-box", now.Singbox)
	line("DPI sets", now.DPISets)
	line("Language", now.Language)
	if now.LogToFile {
		line("Log file", "on — vair.log is the end of the file, earlier launches included")
	} else {
		line("Log file", "off — vair.log is this launch's log from memory only (Settings → System → «Save logs to a file» keeps it across launches)")
	}
	b.WriteString("\nWhat happened:\n")
	if n := strings.TrimSpace(in.Note); n != "" {
		b.WriteString(n + "\n")
	} else {
		b.WriteString("—\n")
	}
	return b.String()
}

// reportHelper is the helper as this copy sees it.
func reportHelper(st string) string {
	if v := tunclient.LastVersion(); v != "" {
		return st + ", version " + v
	}
	return st
}

// reportInterfaces lists the adapters by name and state: which are up, which
// is whose (another VPN's adapter is one of the things a report is for), with
// no address at all. Where the system offers no more, this is network.txt.
func reportInterfaces() string {
	ifs, err := net.Interfaces()
	if err != nil {
		return "interfaces: " + err.Error() + "\n"
	}
	var b strings.Builder
	for _, it := range ifs {
		addrs, _ := it.Addrs()
		v4, v6 := 0, 0
		for _, a := range addrs {
			if p, err := netip.ParsePrefix(a.String()); err == nil {
				if p.Addr().Is4() {
					v4++
				} else {
					v6++
				}
			}
		}
		fmt.Fprintf(&b, "%-40s %-28s mtu %-5d IPv4 %d, IPv6 %d\n", it.Name, it.Flags.String(), it.MTU, v4, v6)
	}
	return b.String()
}

// reportLog is the log for the report. With "Save logs to a file" on it is the
// end of the file — earlier launches too — written out first, so the last
// seconds are in it. With it off there is no file to read: the report takes the
// log this launch holds in memory, the Logs panel's, and says so on its first
// line.
func reportLog(now Snapshot) string {
	if now.LogToFile {
		return tailFile(now.LogFile, reportLogLines)
	}
	var b strings.Builder
	b.WriteString("# \"Save logs to a file\" is off: this is the log of this launch only, from memory (the last lines the Logs panel holds). Earlier launches are not here.\n")
	for _, ln := range now.LogLines {
		b.WriteString(time.UnixMilli(ln.T).Format("2006-01-02 15:04:05.000") + " [" + ln.Lvl + "] " + ln.Src + ": " + ln.Msg + "\n")
	}
	return b.String()
}

// tailFile is the last n lines of a log — of the file it was before it was
// last started anew too (path.1) — or a line saying why there are none.
func tailFile(path string, n int) string {
	var ring []string
	why := ""
	for _, p := range []string{path + ".1", path} {
		f, err := os.Open(p)
		if err != nil {
			if p == path {
				why = "(the log could not be read: " + err.Error() + ")\n"
			}
			continue
		}
		sc := bufio.NewScanner(io.LimitReader(f, 256<<20))
		sc.Buffer(make([]byte, 64<<10), 1<<20)
		for sc.Scan() {
			if len(ring) == n {
				ring = ring[1:]
			}
			ring = append(ring, sc.Text())
		}
		if err := sc.Err(); err != nil {
			why = "(the rest of the log could not be read: " + err.Error() + ")\n"
		}
		f.Close()
	}
	if len(ring) == 0 {
		return why
	}
	return strings.Join(ring, "\n") + "\n" + why
}
