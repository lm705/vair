package core

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"strings"

	"vair/internal/dpi"
	"vair/internal/link"
	"vair/internal/report"
)

// The diagnostics report is internal/report's; here is what the program tells
// it about itself.

// TesterReportInput is what the user adds in the report dialog. (The name is
// from the test builds; the generated bindings carry it.)
type TesterReportInput struct {
	Note    string `json:"note"`
	WithLog bool   `json:"with_log"`
	// Checks runs the network checks of checks.txt before saving.
	Checks bool `json:"checks"`
}

// ReportDir is where reports are saved: the desktop.
func ReportDir() string { return reportDirFn() }

// reportDirFn is report.Dir; a test points it at a folder of its own.
var reportDirFn = report.Dir

// TesterReport writes the report and returns where.
func TesterReport(in TesterReportInput) (string, error) {
	path, err := report.Write(ReportDir(), report.Input(in), snapshotForReport)
	if err == nil {
		vlog("info", "diagnostics report saved: %s", path)
	}
	return path, err
}

// snapshotForReport is the program as it stands, for a report.
func snapshotForReport() report.Snapshot {
	cs := state.conn.snap()
	sets := dpi.Manifest()
	xray, singbox := engineBins()
	s := report.Snapshot{
		Version: appVersion, Build: buildKind(), Helper: helperServiceState(),
		Xray: xrayVersionString(), Singbox: singboxVersionString(), DPISets: sets.Version,
		LogFile: logFilePath(), LogLines: logs.Snapshot(),
		Connection: report.Connection{
			Status: string(cs.Status), Mode: string(cs.Mode), Name: cs.EntryName, Chain: cs.Chain, Adapter: cs.TUNIface,
			SystemProxy: cs.SystemProxy, HTTPPort: cs.HTTPPort, Started: cs.StartedAt, Silent: cs.NoAnswer, Error: cs.ErrMsg, Blocked: cs.Blocked,
		},
		Session:         SessionInfo(),
		PersistentBlock: PersistentKillSwitchHeld(), BlockGap: BlockGapReason(), Leak: lastLeakResult(),
		DPI: map[string]any{
			"status":   dpi.Status(),
			"sets":     sets.Version,
			"pick":     dpi.PickStatus(),
			"vpn_pick": dpi.VPNPickStatus(),
		},
		Engines: []string{xray, singbox}, Servers: serverHosts(cs), CheckURL: tunnelCheckURL(),
		Configs: lastEngineConfigs(),
	}
	for _, svc := range sets.Services {
		s.DPIChecks = append(s.DPIChecks, svc.Check...)
	}
	settingsMu.RLock()
	// Written out under the lock: its lists are the live ones.
	if b, err := json.Marshal(appSettings); err == nil {
		s.Settings = json.RawMessage(b)
	}
	s.Language, s.LogToFile = appSettings.Language, appSettings.LogToFile
	s.KillSwitchTUN, s.KillSwitchProxy = tunKillSwitchOf(appSettings), appSettings.ProxyKillSwitch
	settingsMu.RUnlock()
	if s.LogToFile {
		logs.FlushFile()
	}
	if cs.Status != ConnConnected {
		return s
	}
	s.CheckURL = liveCheckURL(state.conn)
	if cs.HTTPPort > 0 {
		user, pass := proxyHttpCreds()
		s.Paths = append(s.Paths, report.Path{Name: fmt.Sprintf("Vair's local proxy (port %d)", cs.HTTPPort), Transport: makeSharedTransport(cs.HTTPPort, user, pass)})
	}
	state.conn.mu.Lock()
	hop := state.conn.hopHTTPPort
	state.conn.mu.Unlock()
	if hop > 0 {
		s.Paths = append(s.Paths, report.Path{Name: "the server's engine, around the tunnel", Transport: makeSharedTransport(hop, proxyAuthUser, proxyAuthPass)})
	}
	return s
}

// buildKind says how this copy runs.
func buildKind() string {
	if testerBuild {
		return copyKind() + ", test build"
	}
	return copyKind()
}

// serverHosts are the host names of the VPN servers a report could name:
// the connected one and those of the open tab. Addresses are left to the
// address masking.
func serverHosts(cs ConnState) []string {
	seen := map[string]bool{}
	var out []string
	note := func(raw string) {
		n, err := link.ParseNode(raw)
		if err != nil || n == nil {
			return
		}
		h := strings.ToLower(strings.TrimSpace(n.Host))
		if h == "" || seen[h] || !strings.Contains(h, ".") {
			return
		}
		if _, err := netip.ParseAddr(h); err == nil {
			return
		}
		seen[h] = true
		out = append(out, h)
	}
	for _, raw := range []string{cs.ConnRaw, permanentExit()} {
		if raw != "" {
			note(raw)
		}
	}
	entries := loadTabEntries(activeTabID())
	if len(entries) > 2000 {
		entries = entries[:2000]
	}
	for _, e := range entries {
		e.mu.Lock()
		raw := e.Raw
		e.mu.Unlock()
		note(raw)
	}
	return out
}
