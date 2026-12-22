package core

import (
	"encoding/json"
	"os"
	"strings"
	"testing"

	"vair/internal/link"
)

// TestDumpHybridTUNConfigs writes the two engine configurations the app would
// generate for one node, so they can be run by hand on a test machine.
//
// Not a test of anything: a fixture generator, skipped unless asked. The point
// is that the files are OURS — the same builders the connect path calls — so
// what runs in the VM is what the program would have run.
//
//	VAIR_DUMP_NODE='vless://…' VAIR_DUMP_DIR=C:\out go test ./core -run DumpHybrid -count=1
func TestDumpHybridTUNConfigs(t *testing.T) {
	raw := os.Getenv("VAIR_DUMP_NODE")
	dir := os.Getenv("VAIR_DUMP_DIR")
	if raw == "" || dir == "" {
		t.Skip("fixture generator: set VAIR_DUMP_NODE and VAIR_DUMP_DIR")
	}
	n, err := link.ParseNode(raw)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	settingsMu.Lock()
	appSettings.DirectApps = []string{os.Getenv("VAIR_DUMP_APP")}
	appSettings.DirectAppsDisabled = false
	appSettings.RoutingMode = "proxy_all"
	settingsMu.Unlock()

	// The two halves must agree on the credentials of the local hop between them,
	// exactly as the connect path arranges: it hands the same pair to both.
	proxyAuthUser, proxyAuthPass = "vmtest", "vmtest"
	xray := buildXrayConfigForNode(n, 10809, 10808, proxyAuthUser, proxyAuthPass, "", "")
	sb := buildHybridTUNConfig("vair-test", n.Host, 10809, 10808, false)
	for name, cfg := range map[string]interface{}{"xray.json": xray, "singbox.json": sb} {
		b, err := json.MarshalIndent(cfg, "", "  ")
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if err := os.WriteFile(dir+string(os.PathSeparator)+name, b, 0o644); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		t.Logf("wrote %s (%d bytes)", name, len(b))
	}
}

// TestDumpProxyConfig writes the proxy-mode xray configuration the app would
// generate, so a routing question can be answered by running it rather than by
// reading the rule list and hoping.
//
//	VAIR_DUMP_NODE='vless://…' VAIR_DUMP_DIR=C:\out VAIR_DUMP_MODE=bypass_countries //	  VAIR_DUMP_CC=ru go test ./core -run DumpProxy -count=1
func TestDumpProxyConfig(t *testing.T) {
	raw := os.Getenv("VAIR_DUMP_NODE")
	dir := os.Getenv("VAIR_DUMP_DIR")
	if raw == "" || dir == "" {
		t.Skip("fixture generator: set VAIR_DUMP_NODE and VAIR_DUMP_DIR")
	}
	n, err := link.ParseNode(raw)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	settingsMu.Lock()
	appSettings.RoutingMode = os.Getenv("VAIR_DUMP_MODE")
	if d := os.Getenv("VAIR_DUMP_DIRECT"); d != "" {
		appSettings.DirectDomains = strings.Split(d, ",")
		appSettings.DirectDomainsDisabled = false
	}
	if cc := os.Getenv("VAIR_DUMP_CC"); cc != "" {
		appSettings.BypassCountries = []string{cc}
	}
	settingsMu.Unlock()

	proxyAuthUser, proxyAuthPass = "vmtest", "vmtest"
	cfg := buildXrayConfigForNode(n, 10809, 10808, proxyAuthUser, proxyAuthPass, "", "")
	b, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	if err := os.WriteFile(dir+string(os.PathSeparator)+"xray-proxy.json", b, 0o644); err != nil {
		t.Fatalf("write: %v", err)
	}
	t.Logf("wrote xray-proxy.json (%d bytes)", len(b))
}
