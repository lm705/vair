package core

import (
	"encoding/json"
	"os"
	"strings"
	"testing"
)

// The generated configuration must be one the engine will actually start on, in
// every routing mode — with the settings that used to make two of them FATAL.
func TestGeneratedTUNConfigsAreWritten(t *testing.T) {
	dir := os.Getenv("VAIR_GEN_OUT")
	if dir == "" {
		t.Skip("set VAIR_GEN_OUT to write the generated configs")
	}
	// The rule-sets land beside the configs that name them, so the files the
	// generated paths point at are still there when sing-box is asked to check
	// them — and nothing is written into the source tree.
	// The builders refresh their rule-sets on the way past, and the refresh
	// writes where binDir points — which in a test is the source tree. Send it
	// somewhere disposable instead.
	SetBinDir(dir)
	t.Cleanup(func() { SetBinDir("") })
	// And engine paths, so the sweep validates the carve-out shape that actually
	// ships (process_path_regex) rather than the unregistered fallback.
	state.mu.Lock()
	prevX, prevS := state.xrayBin, state.singboxBin
	state.xrayBin, state.singboxBin = dir+"/xray.exe", dir+"/sing-box.exe"
	state.mu.Unlock()
	t.Cleanup(func() {
		state.mu.Lock()
		state.xrayBin, state.singboxBin = prevX, prevS
		state.mu.Unlock()
	})

	settingsMu.Lock()
	saved := appSettings
	appSettings.RuSitesDirect = true // the setting that names geosite-ru in DNS
	appSettings.DNSLeakProtection = true
	appSettings.IPv6Mode = "tunnel" // v6 asked for, so the new refusal can apply
	settingsMu.Unlock()
	t.Cleanup(func() { settingsMu.Lock(); appSettings = saved; settingsMu.Unlock() })

	t.Logf("this machine has a global IPv6 address: %v", hostHasGlobalIPv6())
	t.Logf("geosite-ru.srs present: %v (%s)", fileExists(ruRuleSetLocalPath("geosite-ru.srs")), ruRuleSetLocalPath("geosite-ru.srs"))
	// Both halves of the FakeIP switch: it changes the DNS block, and the DNS
	// block is where a rule can name a server or a rule-set that does not exist.
	for _, fakeIP := range []bool{false, true} {
		settingsMu.Lock()
		appSettings.FakeIPDisabled = !fakeIP
		settingsMu.Unlock()
		suffix := ""
		if fakeIP {
			suffix = "_fakeip"
		}
		for _, mode := range []string{"proxy_all", "only_blocked", "only_blocked_cn", "only_selected", "bypass_countries"} {
			settingsMu.Lock()
			appSettings.RoutingMode = mode
			settingsMu.Unlock()
			cfg := buildHybridTUNConfig("vairtest", "1.2.3.4", 10809, 10808, false)
			b, err := json.MarshalIndent(cfg, "", "  ")
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(dir+"/gen_"+mode+suffix+".json", b, 0o644); err != nil {
				t.Fatal(err)
			}
		}
	}

	// TUN with the DPI bypass running: its sites get the direct rule right after
	// the block (singboxRoutingRulesFor with dpiDirect) and their own DoH server,
	// which `sing-box check` has to accept too.
	settingsMu.Lock()
	appSettings.FakeIPDisabled = true
	appSettings.RoutingMode = "proxy_all"
	settingsMu.Unlock()
	dpi.Lock()
	prevRun := dpi.run
	dpi.run.on = true
	dpi.run.routed = []string{"discord.com", "meduza.io"}
	dpi.Unlock()
	defer func() {
		dpi.Lock()
		dpi.run = prevRun
		dpi.Unlock()
	}()
	tunDPI := buildHybridTUNConfig("vairtest", "1.2.3.4", 10809, 10808, false)
	b, err := json.MarshalIndent(tunDPI, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), "meduza.io") {
		t.Fatal("the TUN config does not carry the bypass sites")
	}
	if err := os.WriteFile(dir+"/gen_tun_dpi.json", b, 0o644); err != nil {
		t.Fatal(err)
	}

	// The same in a direct-by-default mode, whose DNS module is a builder of its
	// own: the bypass sites' DoH server there too.
	settingsMu.Lock()
	prevMode := appSettings.RoutingMode
	appSettings.RoutingMode = "only_selected"
	settingsMu.Unlock()
	tunDPIDirect := buildHybridTUNConfig("vairtest", "1.2.3.4", 10809, 10808, false)
	settingsMu.Lock()
	appSettings.RoutingMode = prevMode
	settingsMu.Unlock()
	if b, err = json.MarshalIndent(tunDPIDirect, "", "  "); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), "dns-dpi") {
		t.Fatal("the direct-default TUN config does not resolve the bypass sites over DoH")
	}
	if err := os.WriteFile(dir+"/gen_tun_dpi_direct_default.json", b, 0o644); err != nil {
		t.Fatal(err)
	}
}
