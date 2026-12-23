package core

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
	"vair/internal/osutil"
)

// An imported file goes through the checks of a settings save, and the
// traffic totals and the session mark stay this computer's.
func TestAnImportIsCheckedAndKeepsThisMachinesState(t *testing.T) {
	withProxySettings(t, func(s *AppSettings) {
		s.StatsTotalUp, s.StatsTotalDown = 111, 222
		s.PingTestURL = "https://www.google.com/generate_204"
		s.LastSessionActive = false
	})
	exp := settingsExport{Version: settingsExportVersion, AppSettings: AppSettings{
		StatsTotalUp: 9, StatsTotalDown: 9,
		PingTestURL:       "gstatic.com/generate_204",
		LastSessionActive: true, ReconnectOnStart: true,
		AutoHealthSec: 100000, AutoRankMode: rankBySpeedLast,
	}}
	body, _ := json.Marshal(exp)
	if res := importSettings(body, false, ""); res != "" {
		t.Fatalf("import: %s", res)
	}
	got := GetSettings()
	if got.StatsTotalUp != 111 || got.StatsTotalDown != 222 {
		t.Errorf("traffic totals %d/%d, want this machine's", got.StatsTotalUp, got.StatsTotalDown)
	}
	if got.PingTestURL != "https://www.google.com/generate_204" {
		t.Errorf("a refused value was imported: %q", got.PingTestURL)
	}
	if got.LastSessionActive {
		t.Error("the other computer's session mark was imported")
	}
	if got.AutoHealthSec != 600 || !got.AutoRankBySpeed {
		t.Errorf("AUTO's settings came unchecked: every %d s, by speed %v", got.AutoHealthSec, got.AutoRankBySpeed)
	}
	if !got.ReconnectOnStart {
		t.Error("an ordinary setting from the file was not imported")
	}
}

// The key to this Vair is not written into a file made to be handed on, and a
// file cannot bring a key of its own or open the web interface.
func TestRemoteAccessIsNeitherExportedNorImported(t *testing.T) {
	withProxySettings(t, func(s *AppSettings) {
		s.RemoteEnabled, s.RemoteToken, s.RemotePort = false, "mine", 20001
	})
	var out bytes.Buffer
	if err := writeSettingsExport(&out, buildSettingsExport(), nil); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(out.String(), `"remote_`+`token"`) || strings.Contains(out.String(), "mine") {
		t.Error("the remote-access key is in the export")
	}
	body := `{"version":1,"app_settings":{"remote_enabled":true,"remote_token":"theirs","remote_port":20002,"remote_ip":"192.0.2.9"}}`
	if res := importSettings([]byte(body), false, ""); res != "" {
		t.Fatal(res)
	}
	if s := GetSettings(); s.RemoteEnabled || s.RemoteToken != "mine" || s.RemotePort != 20001 || s.RemoteIP != "" {
		t.Errorf("remote access after an import: on %v, key %q, port %d, address %q", s.RemoteEnabled, s.RemoteToken, s.RemotePort, s.RemoteIP)
	}
}

// A file that does not mention a setting leaves it at its default, as a
// settings file read at a start does: an old export switched the protections
// off.
func TestAnImportDoesNotSwitchOffWhatItDoesNotMention(t *testing.T) {
	withProxySettings(t, func(s *AppSettings) {})
	if res := importSettings([]byte(`{"version":1,"app_settings":{"language":"en","kill_switch":false}}`), false, ""); res != "" {
		t.Fatal(res)
	}
	s := GetSettings()
	if !s.DNSLeakProtection || !s.AutoPingRefresh || !s.DeepLinkEnabled || !s.HideHints || s.AutoMaxLatencyMs != 300 {
		t.Errorf("switched off by a file that does not mention them: %+v", s)
	}
	if s.KillSwitch || s.Language != "en" {
		t.Error("what the file does say was not imported")
	}
}

// Windows signs in to the computer a \\server\share path names: imported tabs do
// not read such files until the user switches them on.
func TestImportedFilesOnOtherComputersAreSwitchedOff(t *testing.T) {
	if !osutil.NetworkPath(`\\192.0.2.1\s\a.txt`) {
		t.Skip("paths do not name computers on this system")
	}
	tabs := []persistedTab{{ID: "a", SourceFiles: []TabFile{
		{Path: `C:\lists\a.txt`}, {Path: `\\192.0.2.1\s\a.txt`}, {Path: `//192.0.2.1/s/a.txt`},
		{Path: ` \\?\UNC\192.0.2.1\s\a.txt`}, {Path: `\\192.0.2.1\s\b.txt`, Disabled: true},
	}}}
	if n := switchOffNetworkFiles(tabs); n != 3 {
		t.Errorf("%d files switched off, want 3", n)
	}
	for i, f := range tabs[0].SourceFiles {
		if f.Disabled != (i > 0) {
			t.Errorf("%s: switched off = %v", f.Path, f.Disabled)
		}
	}
}
