package core

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"vair/helper/validate"

	"vair/internal/link"

	"vair/internal/tunclient"
)

// windowsHelperOptions are the limits the Windows helper service passes: its
// rule-set staging directory, in Windows mode. A literal on purpose, as on
// Linux — a wider set in the service should fail this test until somebody
// widens it here deliberately.
var windowsHelperOptions = validate.Options{
	Windows:             true,
	AllowedPathPrefixes: []string{`C:\ProgramData\Vair\rulesets`},
}

// The app builds the TUN configuration, the Windows service decides whether to
// run it, and the two sit on opposite sides of a pipe. A mismatch would surface
// as "config rejected" on a user's machine with the app having no idea why, so
// the configurations the app really generates are put through the service's
// judgement here.
func TestGeneratedTUNConfigPassesTheWindowsHelperValidator(t *testing.T) {
	hy2, err := link.ParseNode("hysteria2://letmein@example.org:443?sni=example.org#udp-test")
	if err != nil {
		t.Fatalf("parse hysteria2: %v", err)
	}
	hy2b, err := link.ParseNode("hysteria2://letmein@example.net:443?sni=example.net#udp-exit")
	if err != nil {
		t.Fatalf("parse hysteria2: %v", err)
	}
	cases := []struct {
		name string
		cfg  map[string]interface{}
	}{
		{"pure sing-box", buildSingboxTUNConfig(hy2, tunIfaceName())},
		{"hybrid with xray", buildHybridTUNConfig(tunIfaceName(), "203.0.113.139", 10818)},
	}
	if chain := buildSingboxChainTUNConfig([]*link.Node{hy2, hy2b}, tunIfaceName()); chain != nil {
		cases = append(cases, struct {
			name string
			cfg  map[string]interface{}
		}{"sing-box chain", chain})
	}
	shared := tunSession()
	shared.KeepInTunnel()
	cases = append(cases, struct {
		name string
		cfg  map[string]interface{}
	}{"a computer that shares its connection", shared.HybridTUN([]*link.Node{mustNode(t, "ss://YWVzLTEyOC1nY206cA==@203.0.113.139:443#x")}, tunIfaceName(), 10818)})
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if len(tc.cfg) == 0 {
				t.Fatal("the builder produced nothing — a test that proves nothing")
			}
			raw, err := json.Marshal(tc.cfg)
			if err != nil {
				t.Fatalf("marshal: %v", err)
			}
			if _, err := validate.Config(raw, windowsHelperOptions); err != nil {
				t.Errorf("the Windows helper would refuse what we generate: %v\n%s", err, raw)
			}
		})
	}
}

// A rule-set the app refreshed lives in its own folder, which the service will
// not read; it is handed over and the configuration names the service's copy —
// and the result is what the service accepts. A set that cannot be handed over
// is left out rather than named where the service would refuse it.
func TestRuleSetsAreHandedToTheWindowsService(t *testing.T) {
	dir := t.TempDir()
	local := filepath.Join(dir, "geosite-ru.srs")
	if err := os.WriteFile(local, []byte("SRS"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := map[string]interface{}{
		"inbounds": []interface{}{map[string]interface{}{"type": "tun", "interface_name": "vair-12"}},
		"route": map[string]interface{}{
			"rule_set": []interface{}{
				map[string]interface{}{"type": "local", "tag": "geosite-ru", "format": "binary", "path": local},
				map[string]interface{}{"type": "local", "tag": "gone", "format": "binary", "path": filepath.Join(dir, "missing.srs")},
			},
		},
	}
	tunclient.ResolveRuleSets(cfg, func(name string, data []byte) (string, error) {
		return `C:\ProgramData\Vair\rulesets\` + name, nil
	}, packagedRuleSet)
	sets := cfg["route"].(map[string]interface{})["rule_set"].([]interface{})
	if len(sets) != 1 || sets[0].(map[string]interface{})["path"] != `C:\ProgramData\Vair\rulesets\geosite-ru.srs` {
		t.Fatalf("rule sets after staging: %v", sets)
	}
	raw, _ := json.Marshal(cfg)
	if _, err := validate.Config(raw, windowsHelperOptions); err != nil {
		t.Errorf("the service would refuse the staged configuration: %v", err)
	}
}
