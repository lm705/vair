package core

import (
	"encoding/json"
	"strings"
	"testing"

	"vair/internal/link"

	"vair/internal/enginecfg"
)

const insecureVless = "vless://11111111-2222-3333-4444-555555555555@203.0.113.7:443?security=tls&sni=dpi.test&type=tcp&encryption=none&allowInsecure=1#insecure"

// xray 26 stops before it starts on "allowInsecure": true, so every such
// configuration failed to connect at all. It runs on sing-box now, and xray is
// never handed the field.
func TestAConfigWithoutACertificateCheckRunsOnSingbox(t *testing.T) {
	n := mustNode(t, insecureVless)
	if e := enginecfg.EngineForNode(n); e != "singbox" {
		t.Fatalf("engine %q, want singbox", e)
	}
	out := singboxOutboundForNode(n)
	tls, _ := out["tls"].(map[string]interface{})
	if tls == nil || tls["insecure"] != true {
		t.Fatalf("sing-box tls %v, want insecure", tls)
	}
	// The fingerprint from Settings, as on xray.
	if u, _ := tls["utls"].(map[string]interface{}); u == nil || u["fingerprint"] != "chrome" {
		t.Errorf("sing-box utls %v, want the configured fingerprint", tls["utls"])
	}
	b, _ := json.Marshal(buildXrayConfigForNode(n, 0, 1080))
	if strings.Contains(string(b), "allowInsecure") {
		t.Error("the xray config carries allowInsecure, which xray refuses")
	}

	// A transport only xray carries keeps the configuration on xray — with the
	// certificate checked, since xray has no way not to.
	x := mustNode(t, strings.Replace(insecureVless, "type=tcp", "type=xhttp", 1))
	if e := enginecfg.EngineForNode(x); e != "xray" {
		t.Errorf("xhttp: engine %q, want xray", e)
	}

	// A pin is what xray offers instead: it stays on xray, pinned.
	const pin = "ff88be1c04526afacf6700000000000000000000000000000000000000000000"

	p := mustNode(t, strings.Replace(insecureVless, "#insecure", "&pcs="+pin+"#pinned", 1))
	if e := enginecfg.EngineForNode(p); e != "xray" {
		t.Fatalf("pinned: engine %q, want xray", e)
	}
	b, _ = json.Marshal(buildXrayConfigForNode(p, 0, 1080))
	if !strings.Contains(string(b), `"pinnedPeerCertSha256":"`+pin+`"`) || strings.Contains(string(b), "allowInsecure") {
		t.Errorf("pinned xray config: %s", b)
	}
}

// A pin xray cannot read is refused in words, not by the engine's parser.
func TestACertificatePinIsChecked(t *testing.T) {
	good := []string{
		strings.Repeat("ab", 32),
		strings.ToUpper(strings.Repeat("ab:", 31) + "ab"),
		strings.Repeat("0", 64) + "," + strings.Repeat("f", 64),
	}
	for _, g := range good {
		if !link.ValidCertPins(g) {
			t.Errorf("%q refused", g)
		}
	}
	bad := []string{"", "zz", strings.Repeat("a", 63), "/4i+HARSavrPZy0WcdNT0000000000000000000000=", strings.Repeat("a", 64) + ",zz"}
	for _, b := range bad {
		if link.ValidCertPins(b) {
			t.Errorf("%q accepted", b)
		}
	}
	n := mustNode(t, strings.Replace(insecureVless, "#insecure", "&pcs=zz#bad", 1))
	if r := enginecfg.UnsupportedReason(n); !strings.Contains(r, "pcs=") {
		t.Errorf("reason %q, want one about pcs=", r)
	}
	if _, err := link.FormToURL(link.ConfigForm{Protocol: "vless", Address: "203.0.113.7", Port: 443, UUID: "11111111-2222-3333-4444-555555555555", Security: "tls", PinnedCert: "zz"}); err == nil {
		t.Error("the form saved a pin xray cannot read")
	}
	u, err := link.FormToURL(link.ConfigForm{Protocol: "trojan", Address: "203.0.113.7", Port: 443, Password: "p", Security: "tls", PinnedCert: strings.Repeat("ab", 32)})
	if err != nil || !strings.Contains(u, "pcs="+strings.Repeat("ab", 32)) {
		t.Errorf("trojan form: %q %v", u, err)
	}
	// And back: the form shows the pin of a link it edits.
	if f := link.ConfigToForm(mustNode(t, u)); f.PinnedCert != strings.Repeat("ab", 32) {
		t.Errorf("form from link: pin %q", f.PinnedCert)
	}
}

// A chain was recorded as its exit alone, and a restore brought the exit back
// connected directly. The whole chain is recorded and found again; a chain
// with a hop gone is not restored at all.
func TestAChainIsRestoredAsAChain(t *testing.T) {
	const id = "tab-restore-test"
	withScratchTab(t, id)
	a := entryOf(EntryData{Raw: "socks5://10.0.2.2:18100#farm-0", Name: "farm-0", Protocol: "socks"})
	b := entryOf(EntryData{Raw: "socks5://10.0.2.2:18101#farm-1", Name: "farm-1", Protocol: "socks"})
	state.mu.Lock()
	state.tabEntries[id] = []*ConfigEntry{a, b}
	state.mu.Unlock()
	withProxySettings(t, func(s *AppSettings) {})

	recordLastConnected(b.Raw, []string{a.Raw, b.Raw}, ModeProxy)
	settingsMu.RLock()
	raw, chain := appSettings.LastConnectedRaw, append([]string(nil), appSettings.LastConnectedChain...)
	settingsMu.RUnlock()
	if raw != b.Raw || len(chain) != 2 || chain[0] != a.Raw {
		t.Fatalf("recorded %q %v", raw, chain)
	}
	entries, tab, lost := restoreTargets(raw, chain)
	if lost != "" || tab != id || len(entries) != 2 || entries[0] != a || entries[1] != b {
		t.Fatalf("targets %v %q lost %q", entries, tab, lost)
	}

	// The entry hop gone: nothing, and the message names it.
	state.mu.Lock()
	state.tabEntries[id] = []*ConfigEntry{b}
	state.mu.Unlock()
	if entries, _, lost := restoreTargets(raw, chain); lost != "farm-0" || entries != nil {
		t.Errorf("with the entry gone: %v, lost %q", entries, lost)
	}

	// A single configuration afterwards clears the chain.
	recordLastConnected(b.Raw, nil, ModeProxy)
	settingsMu.RLock()
	n := len(appSettings.LastConnectedChain)
	settingsMu.RUnlock()
	if n != 0 {
		t.Errorf("a single connection left a chain of %d recorded", n)
	}
}

// The session panel shows what the ClientHello was built with.
func TestTheSessionShowsTheDPISettings(t *testing.T) {
	withProxySettings(t, func(s *AppSettings) {
		s.TLSFingerprint = "firefox"
	})
	f := captureSessionFacts("")
	if f.Fingerprint != "firefox" {
		t.Errorf("facts %+v", f)
	}
	if l := certCheckLabel(mustNode(t, insecureVless)); l != "not checked (allowInsecure)" {
		t.Errorf("label %q", l)
	}
	// The same request on a transport only xray has: xray checks the
	// certificate whatever the link asks, and the panel must not say otherwise.
	xhttp := "vless://11111111-2222-3333-4444-555555555555@203.0.113.7:443?security=tls&sni=dpi.test&type=xhttp&encryption=none&allowInsecure=1#x"
	if n := mustNode(t, xhttp); enginecfg.EngineForNode(n) != "xray" {
		t.Fatalf("the xhttp configuration runs on %s, not xray: the case below tests nothing", enginecfg.EngineForNode(n))
	} else if l := certCheckLabel(n); l != "checked" {
		t.Errorf("xhttp with allowInsecure, run on xray: label %q, want checked", l)
	}
	// SOCKS over TLS stays on xray as well (sing-box has no TLS for SOCKS).
	n := mustNode(t, "socks://dXNlcjpwYXNz@203.0.113.7:1080?security=tls&sni=dpi.test&allowInsecure=1#s")
	if n.Proxy == nil || !n.Proxy.TLS || !n.Proxy.AllowInsecure || enginecfg.EngineForNode(n) != "xray" {
		t.Fatalf("SOCKS over TLS with allowInsecure: %+v on %s, want TLS, allowInsecure, xray", n.Proxy, enginecfg.EngineForNode(n))
	}
	if l := certCheckLabel(n); l != "checked" {
		t.Errorf("SOCKS over TLS with allowInsecure, run on xray: label %q, want checked", l)
	}
}

// What xray says about a raw JSON configuration carrying allowInsecure is put
// in words the window can translate.
func TestTheAllowInsecureRefusalIsExplained(t *testing.T) {
	msg := `...infra/conf: Failed to build TLS config. > common/errors: The feature "allowInsecure" has been removed and migrated to "pinnedPeerCertSha256".`
	if got := engineErrorText("xray", msg); got != allowInsecureRemoved {
		t.Errorf("got %q", got)
	}
	if got := engineErrorText("xray", "port busy"); got != "xray: port busy" {
		t.Errorf("got %q", got)
	}
}
