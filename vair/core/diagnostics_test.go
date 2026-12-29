package core

import (
	"archive/zip"
	"encoding/json"
	"testing"

	"vair/internal/link"
)

// What the program tells the report about itself: the settings with nothing
// secret left in them — by the names they really have — and the servers of the
// open tab, for the masking.
func TestTheReportOfThisProgram(t *testing.T) {
	withProxySettings(t, func(s *AppSettings) {
		s.RemoteToken, s.SocksUser, s.SocksPass, s.HttpPass = "tok-123", "alice", "pw-1", "pw-2"
		s.TLSFingerprint = "chrome"
		s.BypassCountries = []string{"ru"}
	})
	dir := t.TempDir()
	old := reportDirFn
	reportDirFn = func() string { return dir }
	defer func() { reportDirFn = old }()

	path, err := TesterReport(TesterReportInput{Note: "a test"})
	if err != nil {
		t.Fatal(err)
	}
	zr, err := zip.OpenReader(path)
	if err != nil {
		t.Fatal(err)
	}
	defer zr.Close()
	f, err := zr.Open("settings.json")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	got := map[string]any{}
	if err := json.NewDecoder(f).Decode(&got); err != nil {
		t.Fatal(err)
	}
	for _, k := range []string{"remote_token", "socks_user", "socks_pass", "http_pass"} {
		if got[k] != "‹hidden›" {
			t.Errorf("%s = %v in a report, want it hidden", k, got[k])
		}
	}
	if bc, ok := got["bypass_countries"].([]any); !ok || len(bc) != 1 {
		t.Errorf("bypass_countries = %v, want it as it is (\"bypass\" is not \"pass\")", got["bypass_countries"])
	}
	if got["tls_fingerprint"] != "chrome" {
		t.Errorf("tls_fingerprint = %v, want it as it is", got["tls_fingerprint"])
	}

	raw := "vless://00000000-0000-0000-0000-000000000000@VPN.Example.Net:443?security=none#t"
	if _, err := link.ParseNode(raw); err != nil {
		t.Fatal(err)
	}
	if hosts := serverHosts(ConnState{ConnRaw: raw}); len(hosts) == 0 || hosts[0] != "vpn.example.net" {
		t.Errorf("the connected server is not among the names to mask: %v", hosts)
	}
	const tab = "report-t"
	state.mu.Lock()
	was := state.activeTab
	state.activeTab, state.tabEntries[tab] = tab, []*ConfigEntry{{EntryData: EntryData{Raw: raw}}}
	state.mu.Unlock()
	defer func() {
		state.mu.Lock()
		defer state.mu.Unlock()
		state.activeTab = was
		delete(state.tabEntries, tab)
	}()
	if hosts := serverHosts(ConnState{}); len(hosts) != 1 {
		t.Errorf("the open tab's servers are not among them: %v", hosts)
	}
}
