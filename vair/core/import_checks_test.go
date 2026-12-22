package core

import (
	"encoding/json"
	"testing"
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
	if !got.ReconnectOnStart {
		t.Error("an ordinary setting from the file was not imported")
	}
}
