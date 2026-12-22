package report

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"time"
	"unsafe"

	ole "github.com/go-ole/go-ole"
	"github.com/go-ole/go-ole/oleutil"
	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"

	"vair/helper/winsys"

	"vair/internal/osutil"
)

// system.txt on Windows: what on this machine can stand in a tunnel's way.
// Read through the system's own interfaces — the registry, the service
// manager, Windows Security Center and Windows Firewall over COM, a process
// snapshot — and never by starting PowerShell.

// reportSystem is system.txt.
func reportSystem(now Snapshot) string {
	var b strings.Builder
	b.WriteString(reportIPv6State())
	b.WriteString("\n")
	b.WriteString(reportCoreServices())
	b.WriteString("\n")
	b.WriteString(reportSecurityProducts())
	b.WriteString("\n")
	b.WriteString(reportFirewall())
	b.WriteString("\n")
	b.WriteString(reportRunningPrograms(now.Engines))
	b.WriteString("\n")
	b.WriteString(reportNetworkServices())
	return b.String()
}

// reportExtraEngineDirs: the installed copy's bin folder, which the service
// runs the engines from whatever folder this copy runs from.
func reportExtraEngineDirs() []string {
	exe, err := os.Executable()
	if err != nil {
		return nil
	}
	return []string{filepath.Join(filepath.Dir(exe), "bin")}
}

// reportIPv6State: whether IPv6 is turned off, and how. Many anti-blocking
// guides tell people to turn it off, and both a tunnel's address and its DNS
// behave differently then.
func reportIPv6State() string {
	var b strings.Builder
	b.WriteString("IPv6\n")
	v := "not set (IPv6 on)"
	if k, err := registry.OpenKey(registry.LOCAL_MACHINE, `SYSTEM\CurrentControlSet\Services\Tcpip6\Parameters`, registry.QUERY_VALUE); err == nil {
		if d, _, err := k.GetIntegerValue("DisabledComponents"); err == nil {
			v = fmt.Sprintf("0x%x", d)
		}
		k.Close()
	}
	fmt.Fprintf(&b, "  %-22s %s\n", "DisabledComponents", v)
	fmt.Fprintf(&b, "  %-22s %s\n", "turned off for Vair", yesNo(osutil.SystemIPv6Off()))
	return b.String()
}

// reportCoreServiceNames are the Windows services name resolution, routing and
// the firewall depend on. "Optimizer" tools and tweak scripts switch some of
// them off, and a tunnel then starts slowly or resolves nothing.
var reportCoreServiceNames = []struct{ name, what string }{
	{"Dnscache", "DNS Client"},
	{"Dhcp", "DHCP Client"},
	{"NlaSvc", "Network Location Awareness"},
	{"netprofm", "Network List Service"},
	{"iphlpsvc", "IP Helper"},
	{"nsi", "Network Store Interface"},
	{"BFE", "Base Filtering Engine"},
	{"mpssvc", "Windows Defender Firewall"},
	{"WinHttpAutoProxySvc", "WinHTTP Web Proxy Auto-Discovery"},
	{"Wcmsvc", "Windows Connection Manager"},
}

func reportCoreServices() string {
	var b strings.Builder
	b.WriteString("Windows network services\n")
	m, err := windows.OpenSCManager(nil, nil, windows.SC_MANAGER_CONNECT)
	if err != nil {
		fmt.Fprintf(&b, "  (the service manager could not be asked: %v)\n", err)
		return b.String()
	}
	defer windows.CloseServiceHandle(m)
	for _, s := range reportCoreServiceNames {
		fmt.Fprintf(&b, "  %-22s %-34s %s\n", s.name, s.what, reportServiceState(m, s.name))
	}
	return b.String()
}

// reportServiceState is "running, automatic" and the like.
func reportServiceState(m windows.Handle, name string) string {
	n, _ := windows.UTF16PtrFromString(name)
	h, err := windows.OpenService(m, n, windows.SERVICE_QUERY_STATUS|windows.SERVICE_QUERY_CONFIG)
	if err != nil {
		if errors.Is(err, windows.ERROR_SERVICE_DOES_NOT_EXIST) {
			return "not installed"
		}
		return "(" + err.Error() + ")"
	}
	defer windows.CloseServiceHandle(h)
	st := "state unknown"
	var ss windows.SERVICE_STATUS
	if windows.QueryServiceStatus(h, &ss) == nil {
		st = reportSvcRunState(ss.CurrentState)
	}
	start := ""
	var need uint32
	_ = windows.QueryServiceConfig(h, nil, 0, &need)
	if need > 0 {
		buf := make([]byte, need)
		cfg := (*windows.QUERY_SERVICE_CONFIG)(unsafe.Pointer(&buf[0]))
		if windows.QueryServiceConfig(h, cfg, need, &need) == nil {
			start = reportSvcStartType(cfg.StartType)
		}
	}
	if start != "" {
		return st + ", " + start
	}
	return st
}

func reportSvcRunState(s uint32) string {
	switch s {
	case windows.SERVICE_RUNNING:
		return "running"
	case windows.SERVICE_STOPPED:
		return "stopped"
	case windows.SERVICE_START_PENDING:
		return "starting"
	case windows.SERVICE_STOP_PENDING:
		return "stopping"
	case windows.SERVICE_PAUSED:
		return "paused"
	}
	return fmt.Sprintf("state %d", s)
}

func reportSvcStartType(t uint32) string {
	switch t {
	case windows.SERVICE_BOOT_START:
		return "boot"
	case windows.SERVICE_SYSTEM_START:
		return "system"
	case windows.SERVICE_AUTO_START:
		return "automatic"
	case windows.SERVICE_DEMAND_START:
		return "manual"
	case windows.SERVICE_DISABLED:
		return "DISABLED"
	}
	return ""
}

// reportSecurityProducts asks Windows Security Center which antivirus,
// firewall and antispyware products are registered, and their state. Server
// editions have no Security Center; the report says so.
func reportSecurityProducts() string {
	var b strings.Builder
	b.WriteString("Security products (Windows Security Center)\n")
	type answer struct {
		lines []string
		err   error
	}
	ch := make(chan answer, 1)
	go func() {
		runtime.LockOSThread() // COM state belongs to the thread
		l, err := securityCenterProducts()
		ch <- answer{l, err}
	}()
	select {
	case a := <-ch:
		if a.err != nil {
			fmt.Fprintf(&b, "  (could not be asked: %v)\n", a.err)
		}
		if a.err == nil && len(a.lines) == 0 {
			b.WriteString("  none registered\n")
		}
		for _, l := range a.lines {
			b.WriteString("  " + l + "\n")
		}
	case <-time.After(10 * time.Second):
		b.WriteString("  (Security Center did not answer within 10 s)\n")
	}
	return b.String()
}

func securityCenterProducts() ([]string, error) {
	if err := ole.CoInitializeEx(0, ole.COINIT_MULTITHREADED); err != nil {
		var oe *ole.OleError
		if !errors.As(err, &oe) || oe.Code() != 1 { // S_FALSE: already initialised
			return nil, err
		}
	}
	defer ole.CoUninitialize()
	unk, err := oleutil.CreateObject("WbemScripting.SWbemLocator")
	if err != nil {
		return nil, err
	}
	defer unk.Release()
	loc, err := unk.QueryInterface(ole.IID_IDispatch)
	if err != nil {
		return nil, err
	}
	defer loc.Release()
	svcV, err := oleutil.CallMethod(loc, "ConnectServer", ".", `root\SecurityCenter2`)
	if err != nil {
		return nil, err
	}
	defer svcV.Clear() //nolint:errcheck
	svc := svcV.ToIDispatch()
	var lines []string
	for _, class := range []struct{ class, kind string }{
		{"AntiVirusProduct", "antivirus"},
		{"FirewallProduct", "firewall"},
		{"AntiSpywareProduct", "antispyware"},
	} {
		resV, err := oleutil.CallMethod(svc, "ExecQuery", "SELECT displayName, productState FROM "+class.class)
		if err != nil {
			continue
		}
		res := resV.ToIDispatch()
		_ = oleutil.ForEach(res, func(v *ole.VARIANT) error {
			defer v.Clear() //nolint:errcheck
			item := v.ToIDispatch()
			if item == nil {
				return nil
			}
			name := ""
			if p, err := oleutil.GetProperty(item, "displayName"); err == nil {
				name, _ = p.Value().(string)
				p.Clear() //nolint:errcheck
			}
			stateNote := ""
			if p, err := oleutil.GetProperty(item, "productState"); err == nil {
				stateNote = securityProductState(uint32(variantToInt64(p)))
				p.Clear() //nolint:errcheck
			}
			lines = append(lines, fmt.Sprintf("%-12s %s — %s", class.kind, name, stateNote))
			return nil
		})
		resV.Clear() //nolint:errcheck
	}
	return lines, nil
}

// securityProductState reads Security Center's productState: the middle byte
// says whether the product is on, the low one whether its definitions are up
// to date. Undocumented; only the two values every reader agrees on are
// named, and the raw value follows for the rest.
func securityProductState(s uint32) string {
	on := "other state"
	switch (s >> 8) & 0xff {
	case 0x10:
		on = "on"
	case 0x00:
		on = "off"
	}
	defs := "definitions up to date"
	if s&0xff == 0x10 {
		defs = "definitions out of date"
	}
	return fmt.Sprintf("%s, %s (0x%06x)", on, defs, s)
}

func variantToInt64(v *ole.VARIANT) int64 {
	switch x := v.Value().(type) {
	case int32:
		return int64(x)
	case int64:
		return x
	case uint32:
		return int64(x)
	case int:
		return int64(x)
	case uint64:
		return int64(x)
	}
	return 0
}

// reportFirewall: the profiles, and the rules that matter to Vair — every
// rule for one of its programs, wherever that program is (another client's
// sing-box is one too), and the rules sing-box registers for itself. A block
// rule for one of them stops it whatever Vair's own rules allow: Windows makes
// one when somebody once pressed Cancel in its "allow access" prompt.
func reportFirewall() string {
	var b strings.Builder
	b.WriteString("Windows Firewall\n")
	names := map[string]bool{"vair": true, "vair-helper": true, "sing-box": true, "xray": true, "winws2": true}
	profiles, rules, err := winsys.FirewallReport(func(name, app string) bool {
		if strings.HasPrefix(name, "sing-tun (") || strings.Contains(strings.ToLower(name), "vair") {
			return true
		}
		return app != "" && names[reportProcName(app)]
	})
	if err != nil && len(profiles) == 0 {
		fmt.Fprintf(&b, "  (could not be read: %v)\n", err)
		return b.String()
	}
	for _, p := range profiles {
		cur := ""
		if p.Current {
			cur = " (in force)"
		}
		fmt.Fprintf(&b, "  profile %-8s %s, inbound by default %s, outbound by default %s%s\n", p.Name,
			onOff(p.Enabled), blockAllow(p.BlockInbound), blockAllow(p.BlockOutbound), cur)
	}
	if err != nil {
		fmt.Fprintf(&b, "  (the rules could not be read: %v)\n", err)
		return b.String()
	}
	sort.Slice(rules, func(i, j int) bool { return rules[i].Name < rules[j].Name })
	b.WriteString("  Rules for Vair's programs, for sing-box and xray anywhere, and sing-box's own:\n")
	if len(rules) == 0 {
		b.WriteString("    none\n")
	}
	for _, r := range rules {
		dir := "out"
		if r.Inbound {
			dir = "in"
		}
		act := "BLOCK"
		if r.Allow {
			act = "allow"
		}
		en := "enabled"
		if !r.Enabled {
			en = "disabled"
		}
		app := r.App
		if app == "" {
			app = "(any program)"
		}
		fmt.Fprintf(&b, "    %-5s %-3s %-8s %-18s %s\n      %s\n", act, dir, en, winsys.ProfileNames(r.Profiles), r.Name, app)
	}
	return b.String()
}

func onOff(v bool) string {
	if v {
		return "on"
	}
	return "OFF"
}

func blockAllow(block bool) string {
	if block {
		return "block"
	}
	return "allow"
}

// reportRunningPrograms names the known network programs that are running now
// (reportPrograms), with where they run from. Nothing else from the process
// list leaves the machine.
func reportRunningPrograms(bins []string) string {
	var b strings.Builder
	b.WriteString("Other network programs running now\n")
	snap, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		fmt.Fprintf(&b, "  (the process list could not be read: %v)\n", err)
		return b.String()
	}
	defer windows.CloseHandle(snap)
	own := reportOwnDirs(bins)
	type hit struct{ prog, kind, path string }
	seen := map[string]bool{}
	var hits []hit
	var pe windows.ProcessEntry32
	pe.Size = uint32(unsafe.Sizeof(pe))
	for err = windows.Process32First(snap, &pe); err == nil; err = windows.Process32Next(snap, &pe) {
		exe := windows.UTF16ToString(pe.ExeFile[:])
		p := reportProgramByExe[reportProcName(exe)]
		if p == nil {
			continue
		}
		path := processPath(pe.ProcessID)
		if reportOwnProcess(path, own) {
			continue
		}
		path = reportWhere(path, exe)
		key := strings.ToLower(path)
		if seen[key] {
			continue
		}
		seen[key] = true
		hits = append(hits, hit{p.name, p.kind, path})
	}
	sort.Slice(hits, func(i, j int) bool { return hits[i].prog < hits[j].prog })
	if len(hits) == 0 {
		b.WriteString("  none of the known ones\n")
	}
	for _, h := range hits {
		fmt.Fprintf(&b, "  %-34s %-28s %s\n", h.prog, h.kind, h.path)
	}
	return b.String()
}

// processPath is a process's executable, "" when it cannot be opened (another
// user's, a protected one).
func processPath(pid uint32) string {
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		return ""
	}
	defer windows.CloseHandle(h)
	buf := make([]uint16, windows.MAX_LONG_PATH)
	n := uint32(len(buf))
	if windows.QueryFullProcessImageName(h, 0, &buf[0], &n) != nil {
		return ""
	}
	return windows.UTF16ToString(buf[:n])
}

// reportServicePatterns pick the services and drivers of other VPNs, DPI
// bypasses and traffic filters, by service name or display name (lower case,
// substring). Installed counts as well as running: a driver of an uninstalled
// client goes on filtering.
var reportServicePatterns = []string{
	"windivert", "wintun", "tap0901", "tap-windows", "tapwindows", "wireguard", "openvpn", "ovpn",
	"radmin", "hamachi", "zerotier", "tailscale", "npcap", "cfos", "netlimiter", "killer",
	"adguard", "cloudflare", "warp", "nordvpn", "nordlynx", "proton", "expressvpn", "windscribe", "surfshark",
	"softether", "sevpn", "forti", "anyconnect", "secure client", "globalprotect", "pangps",
	"happ", "hiddify", "nekoray", "throne", "v2ray", "xray", "sing-box", "singbox", "clash", "mihomo",
	"amnezia", "outline", "psiphon", "zapret", "goodbyedpi", "byedpi", "winws",
	"kaspersky", "klif", "kneps", "eset ", "ekrn", "epfw", "dr.web", "spider", "portmaster", "glasswire", "simplewall",
	"vpn",
}

// reportServiceSkip are Windows' own services a pattern above would catch.
var reportServiceSkip = map[string]bool{
	"rasman": true, "sstpsvc": true, "remoteaccess": true, "rasauto": true, "ikeext": true, "policyagent": true,
	"rasagilevpn": true,
}

func reportNetworkServices() string {
	var b strings.Builder
	b.WriteString("Services and drivers of other VPNs, DPI bypasses and filters (installed)\n")
	m, err := windows.OpenSCManager(nil, nil, windows.SC_MANAGER_CONNECT|windows.SC_MANAGER_ENUMERATE_SERVICE)
	if err != nil {
		fmt.Fprintf(&b, "  (the service manager could not be asked: %v)\n", err)
		return b.String()
	}
	defer windows.CloseServiceHandle(m)
	var need, count, resume uint32
	var buf []byte
	for attempt := 0; attempt < 4; attempt++ {
		var p *byte
		if len(buf) > 0 {
			p = &buf[0]
		}
		err = windows.EnumServicesStatusEx(m, windows.SC_ENUM_PROCESS_INFO,
			windows.SERVICE_WIN32|windows.SERVICE_DRIVER, windows.SERVICE_STATE_ALL,
			p, uint32(len(buf)), &need, &count, &resume, nil)
		if err == nil {
			break
		}
		if !errors.Is(err, windows.ERROR_MORE_DATA) {
			fmt.Fprintf(&b, "  (the services could not be listed: %v)\n", err)
			return b.String()
		}
		buf = make([]byte, need+4096)
		count, resume = 0, 0
	}
	if err != nil || count == 0 || len(buf) == 0 {
		b.WriteString("  none\n")
		return b.String()
	}
	ents := unsafe.Slice((*windows.ENUM_SERVICE_STATUS_PROCESS)(unsafe.Pointer(&buf[0])), count)
	var lines []string
	for _, e := range ents {
		name := windows.UTF16PtrToString(e.ServiceName)
		disp := windows.UTF16PtrToString(e.DisplayName)
		ln, ld := strings.ToLower(name), strings.ToLower(disp)
		if reportServiceSkip[ln] || strings.HasPrefix(ln, "vair") {
			continue
		}
		hit := false
		for _, pat := range reportServicePatterns {
			if strings.Contains(ln, pat) || strings.Contains(ld, pat) {
				hit = true
				break
			}
		}
		if !hit {
			continue
		}
		kind := "service"
		if e.ServiceStatusProcess.ServiceType&windows.SERVICE_DRIVER != 0 {
			kind = "driver"
		}
		lines = append(lines, fmt.Sprintf("  %-28s %-7s %-9s %s", name, kind,
			reportSvcRunState(e.ServiceStatusProcess.CurrentState), disp))
	}
	sort.Strings(lines)
	if len(lines) == 0 {
		b.WriteString("  none\n")
	}
	for _, l := range lines {
		b.WriteString(l + "\n")
	}
	return b.String()
}
