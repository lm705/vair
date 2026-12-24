package core

import (
	"net/http"
	"net/http/httptest"
	"strconv"
	"sync/atomic"
	"testing"
)

// The row's IP button end to end: the configuration's own engine starts, the
// check IP service is asked through it, and the row keeps the answer. The
// service here is local, and it must have been reached through the server —
// an engine's own error page would not carry the address.
func TestExitCheckThroughTheConfigsEngine(t *testing.T) {
	xray, singbox := e26Engines(t)
	if xray == "" || singbox == "" {
		t.Skip("xray / sing-box not in bin/ (scripts/download-engines.*) and VAIR_TEST_XRAY / VAIR_TEST_SINGBOX unset")
	}
	e26UseEngines(t, xray, singbox)
	var hits atomic.Int64
	svc := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ip":"198.51.100.23","country":"Netherlands","country_code":"NL","city":"Amsterdam","connection":{"isp":"Example"}}`))
	}))
	defer svc.Close()
	settingsMu.Lock()
	saved := appSettings
	appSettings.CheckIPURL = svc.URL
	settingsMu.Unlock()
	t.Cleanup(func() { settingsMu.Lock(); appSettings = saved; settingsMu.Unlock() })

	port := e26FreePort(t)
	e26Server(t, xray, []string{"run", "-c"}, map[string]interface{}{
		"log": map[string]interface{}{"loglevel": "warning"},
		"inbounds": []interface{}{map[string]interface{}{
			"listen": "127.0.0.1", "port": port, "protocol": "vless",
			"settings":       map[string]interface{}{"clients": []interface{}{map[string]interface{}{"id": e26UUID}}, "decryption": "none"},
			"streamSettings": map[string]interface{}{"network": "ws", "wsSettings": map[string]interface{}{"path": "/ws"}},
		}},
		"outbounds": []interface{}{map[string]interface{}{"protocol": "freedom",
			"settings": map[string]interface{}{"finalRules": []interface{}{
				map[string]interface{}{"action": "allow", "ip": []string{"127.0.0.0/8"}}}}}},
	}, port)

	entry := entryOf(EntryData{Raw: "vless://" + e26UUID + "@127.0.0.1:" + strconv.Itoa(port) + "?type=ws&path=%2Fws#exit"})
	runTheRow := func(e *ConfigEntry) {
		run := beginTest(testOne, "")
		defer run.end()
		run.row(e, "", testExit)
	}
	runTheRow(entry)
	got := entry.snap()
	if got.ExitStatus != StatusOK || got.ExitIP != "198.51.100.23" || got.ExitCC != "NL" || got.ExitCity != "Amsterdam" {
		t.Fatalf("exit check = %+v (err %q)", got, got.ExitErr)
	}
	if hits.Load() == 0 {
		t.Fatal("the check IP service was never reached")
	}

	// A server that is not there: a failed check with a reason, no address.
	dead := entryOf(EntryData{Raw: "vless://" + e26UUID + "@127.0.0.1:" + strconv.Itoa(e26FreePort(t)) + "?type=ws&path=%2Fws#dead"})
	runTheRow(dead)
	if d := dead.snap(); d.ExitStatus != StatusFailed || d.ExitIP != "" || d.ExitErr == "" {
		t.Fatalf("dead server = %+v", d)
	}

	// IP ALL over a tab: every row gets its answer, and the run ends.
	const tab = "exit-all-test"
	good := entryOf(EntryData{Index: 0, Raw: entry.Raw})
	gone := entryOf(EntryData{Index: 1, Raw: dead.Raw})
	state.mu.Lock()
	prevTab, prevEntries := state.activeTab, state.tabEntries[tab]
	state.activeTab = tab
	state.tabEntries[tab] = []*ConfigEntry{good, gone}
	state.mu.Unlock()
	t.Cleanup(func() {
		state.mu.Lock()
		state.activeTab = prevTab
		if prevEntries == nil {
			delete(state.tabEntries, tab)
		} else {
			state.tabEntries[tab] = prevEntries
		}
		state.mu.Unlock()
	})
	beginTest(testExit, tab).list([]*ConfigEntry{good, gone}, tab)
	if g := good.snap(); g.ExitStatus != StatusOK || g.ExitIP != "198.51.100.23" {
		t.Fatalf("IP ALL, live server = %+v", g)
	}
	if g := gone.snap(); g.ExitStatus != StatusFailed {
		t.Fatalf("IP ALL, dead server = %+v", g)
	}
	if testsRun(ofKind(testExit)) {
		t.Fatal("IP ALL still marked running after it ended")
	}
}

// Sorted by exit IP: checked rows first in both directions, by country, then
// by address.
func TestSortByExitIP(t *testing.T) {
	mk := func(idx int, st Status, cc, ip string) *sortKey {
		return &sortKey{idx: idx, exitSt: st, exitCC: cc, exitIP: ip}
	}
	de := mk(0, StatusOK, "DE", "5.5.5.5")
	nl := mk(1, StatusOK, "NL", "1.1.1.1")
	failed := mk(2, StatusFailed, "", "")
	if !lessKey(de, nl, "exit") || lessKey(nl, de, "exit") {
		t.Error("DE should come before NL")
	}
	if !lessKey(nl, de, "exit:desc") {
		t.Error("descending should put NL first")
	}
	if !lessKey(nl, failed, "exit") || !lessKey(nl, failed, "exit:desc") {
		t.Error("a checked row should come before a failed one in both directions")
	}
}
