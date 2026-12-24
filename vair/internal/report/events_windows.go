package report

import (
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"

	"vair/internal/netprobe"
)

// events.txt: what Windows recorded about Vair's programs in the last 30
// days. An engine that crashed, a service the system restarted, a driver
// that would not load, an antivirus that took a file away — each leaves a
// record in the event log and nothing in Vair's own log, since it happened
// to Vair rather than in it. Thirty days: an engine an antivirus took away at
// the install is still missing a month later. Read with the event log's own API (wevtapi), no
// PowerShell; only records that name Vair's programs, its service or its
// drivers are kept, and of those only the fields below — not the user who
// was signed in, not any other program's records.

var (
	modWevtapi    = windows.NewLazySystemDLL("wevtapi.dll")
	procEvtQuery  = modWevtapi.NewProc("EvtQuery")
	procEvtNext   = modWevtapi.NewProc("EvtNext")
	procEvtRender = modWevtapi.NewProc("EvtRender")
	procEvtClose  = modWevtapi.NewProc("EvtClose")
)

const (
	evtQueryChannelPath      = 0x1
	evtQueryReverseDirection = 0x200
	evtRenderEventXML        = 1

	reportEventDays  = 30
	reportEventsKept = 25   // per section, newest first
	reportEventsSeen = 3000 // records read per section at most
)

// reportVairExes are the programs whose crashes and hangs count.
var reportVairExes = map[string]bool{
	"vair.exe": true, "vair-helper.exe": true, "sing-box.exe": true, "xray.exe": true, "winws2.exe": true,
}

// reportVairWords name Vair's files, service and drivers in a record.
var reportVairWords = []string{"vair", "sing-box", "xray", "winws2", "windivert", "wintun", "zapret"}

// winEvent is the part of a record the report reads.
type winEvent struct {
	provider string
	id       int
	at       time.Time
	named    map[string]string // EventData's named values, UserData's leaves
	vals     []string          // every value, in order
}

func (e winEvent) get(name string, i int) string {
	if v, ok := e.named[name]; ok {
		return v
	}
	if i >= 0 && i < len(e.vals) {
		return e.vals[i]
	}
	return ""
}

func (e winEvent) mentions(words []string) bool {
	all := strings.ToLower(strings.Join(e.vals, "\x00"))
	for _, w := range words {
		if strings.Contains(all, w) {
			return true
		}
	}
	return false
}

// parseWinEvent reads a record's XML.
func parseWinEvent(s string) (winEvent, error) {
	e := winEvent{named: map[string]string{}}
	d := xml.NewDecoder(strings.NewReader(s))
	var path []string
	var dataName string
	for {
		tok, err := d.Token()
		if errors.Is(err, io.EOF) {
			return e, nil
		}
		if err != nil {
			return e, err
		}
		switch t := tok.(type) {
		case xml.StartElement:
			path = append(path, t.Name.Local)
			dataName = ""
			for _, a := range t.Attr {
				switch {
				case t.Name.Local == "Provider" && a.Name.Local == "Name":
					e.provider = a.Value
				case t.Name.Local == "TimeCreated" && a.Name.Local == "SystemTime":
					e.at, _ = time.Parse(time.RFC3339Nano, a.Value)
				case t.Name.Local == "Data" && a.Name.Local == "Name":
					dataName = a.Value
				}
			}
		case xml.EndElement:
			if len(path) > 0 {
				path = path[:len(path)-1]
			}
		case xml.CharData:
			v := strings.TrimSpace(string(t))
			if v == "" || len(path) < 2 {
				continue
			}
			leaf := path[len(path)-1]
			switch {
			case path[1] == "System" && leaf == "EventID":
				e.id, _ = strconv.Atoi(v)
			case path[1] == "EventData" || path[1] == "UserData":
				e.vals = append(e.vals, v)
				if dataName != "" {
					e.named[dataName] = v
				} else if path[1] == "UserData" {
					e.named[leaf] = v
				}
			}
		}
	}
}

// queryEvents reads a channel newest first and hands each record to keep,
// which says whether it is one of ours; at most reportEventsKept are kept.
func queryEvents(channel, xpath string, keep func(winEvent) bool) ([]winEvent, error) {
	if err := procEvtQuery.Find(); err != nil {
		return nil, err
	}
	ch, _ := windows.UTF16PtrFromString(channel)
	q, _ := windows.UTF16PtrFromString(xpath)
	h, _, err := procEvtQuery.Call(0, uintptr(unsafe.Pointer(ch)), uintptr(unsafe.Pointer(q)), evtQueryChannelPath|evtQueryReverseDirection)
	if h == 0 {
		return nil, err
	}
	defer procEvtClose.Call(h) //nolint:errcheck
	var out []winEvent
	seen := 0
	handles := make([]uintptr, 64)
	buf := make([]uint16, 8192)
	for seen < reportEventsSeen && len(out) < reportEventsKept {
		var n uint32
		r, _, err := procEvtNext.Call(h, uintptr(len(handles)), uintptr(unsafe.Pointer(&handles[0])), 2000, 0, uintptr(unsafe.Pointer(&n)))
		if r == 0 {
			if errors.Is(err, windows.ERROR_NO_MORE_ITEMS) {
				break
			}
			return out, err
		}
		for _, ev := range handles[:n] {
			seen++
			if len(out) < reportEventsKept {
				if s, err := renderEvent(ev, &buf); err == nil {
					if e, err := parseWinEvent(s); err == nil && keep(e) {
						out = append(out, e)
					}
				}
			}
			procEvtClose.Call(ev) //nolint:errcheck
		}
	}
	return out, nil
}

func renderEvent(ev uintptr, buf *[]uint16) (string, error) {
	for {
		var used, props uint32
		r, _, err := procEvtRender.Call(0, ev, evtRenderEventXML, uintptr(len(*buf)*2), uintptr(unsafe.Pointer(&(*buf)[0])), uintptr(unsafe.Pointer(&used)), uintptr(unsafe.Pointer(&props)))
		if r != 0 {
			return windows.UTF16ToString((*buf)[:used/2]), nil
		}
		if !errors.Is(err, windows.ERROR_INSUFFICIENT_BUFFER) || int(used/2) <= len(*buf) {
			return "", err
		}
		*buf = make([]uint16, used/2+1)
	}
}

// reportEventsXPath: these event ids, the last reportEventDays days.
func reportEventsXPath(ids ...int) string {
	var or []string
	for _, id := range ids {
		or = append(or, "EventID="+strconv.Itoa(id))
	}
	ms := int64(reportEventDays) * 24 * 3600 * 1000
	return fmt.Sprintf("*[System[(%s) and TimeCreated[timediff(@SystemTime) <= %d]]]", strings.Join(or, " or "), ms)
}

// reportEvents is events.txt.
func reportEvents() string {
	var b strings.Builder
	fmt.Fprintf(&b, "Windows' event log, the last %d days: only the records that name Vair's programs, its service or its drivers. Newest first.\n", reportEventDays)
	section := func(title, channel, xpath string, keep func(winEvent) bool, line func(winEvent) string) {
		b.WriteString("\n── " + title + " ──\n")
		evs, err := queryEvents(channel, xpath, keep)
		if err != nil && len(evs) == 0 {
			b.WriteString("  not readable: " + netprobe.Short(err.Error()) + "\n")
			return
		}
		if len(evs) == 0 {
			b.WriteString("  none\n")
			return
		}
		for _, e := range evs {
			b.WriteString("  " + e.at.Local().Format("2006-01-02 15:04:05") + "  " + line(e) + "\n")
		}
	}

	section("Programs that crashed or stopped answering (Application: 1000, 1002)", "Application", reportEventsXPath(1000, 1002),
		func(e winEvent) bool {
			return (e.provider == "Application Error" || e.provider == "Application Hang") &&
				reportVairExes[strings.ToLower(e.get("AppName", 0))]
		},
		func(e winEvent) string {
			app, ver := e.get("AppName", 0), e.get("AppVersion", 1)
			if e.id == 1002 {
				return fmt.Sprintf("%s %s stopped answering and was closed", app, ver)
			}
			return fmt.Sprintf("%s %s crashed in %s (exception %s, offset %s)", app, ver,
				e.get("ModuleName", 3), e.get("ExceptionCode", 6), e.get("FaultingOffset", 7))
		})

	section("The service and the drivers (System: the service manager, driver loading)", "System",
		reportEventsXPath(7000, 7009, 7011, 7022, 7023, 7024, 7026, 7031, 7034, 7043, 219),
		func(e winEvent) bool {
			ok := e.provider == "Service Control Manager" || e.provider == "Microsoft-Windows-Kernel-PnP"
			return ok && e.mentions(reportVairWords)
		},
		func(e winEvent) string {
			what := map[int]string{
				7000: "did not start", 7009: "timed out starting", 7011: "timed out answering the service manager",
				7022: "hung starting", 7023: "stopped with an error", 7024: "stopped with a service error",
				7026: "a boot driver did not load", 7031: "stopped unexpectedly (the system restarts it)",
				7034: "stopped unexpectedly", 7043: "did not shut down in time", 219: "a driver did not load",
			}[e.id]
			return fmt.Sprintf("%s %d: %s — %s", e.provider, e.id, what, strings.Join(e.vals, "; "))
		})

	section("Microsoft Defender on Vair's files (1116–1119; 1123–1124 folder protection)",
		"Microsoft-Windows-Windows Defender/Operational", reportEventsXPath(1116, 1117, 1118, 1119, 1123, 1124),
		func(e winEvent) bool {
			return reportMentionsAny(e.get("Path", -1)+" "+e.get("Process Name", -1), reportVairWords)
		},
		func(e winEvent) string {
			switch e.id {
			case 1123, 1124:
				return fmt.Sprintf("folder protection %s %s writing to %s", map[int]string{1123: "blocked", 1124: "audited"}[e.id], e.get("Process Name", -1), e.get("Path", -1))
			}
			what := map[int]string{1116: "found", 1117: "acted", 1118: "failed to act", 1119: "failed critically"}[e.id]
			return fmt.Sprintf("%s %q in %s — %s", what, e.get("Threat Name", -1), defenderFiles(e.get("Path", -1)), e.get("Action Name", -1))
		})
	return b.String()
}

// defenderFiles is a detection's resources cut to its files: Defender lists
// the process, registry keys and scheduled tasks too, all in one field.
func defenderFiles(path string) string {
	var files []string
	for _, r := range strings.Split(path, ";") {
		r = strings.TrimSpace(r)
		f, ok := strings.CutPrefix(r, "file:_")
		if !ok {
			continue
		}
		if i := strings.Index(f, "->"); i >= 0 {
			f = f[:i]
		}
		files = append(files, f)
	}
	if len(files) == 0 {
		return path
	}
	if len(files) > 3 {
		return strings.Join(files[:3], ", ") + fmt.Sprintf(" and %d more", len(files)-3)
	}
	return strings.Join(files, ", ")
}

func reportMentionsAny(s string, words []string) bool {
	l := strings.ToLower(s)
	for _, w := range words {
		if strings.Contains(l, w) {
			return true
		}
	}
	return false
}
