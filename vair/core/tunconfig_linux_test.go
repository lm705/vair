package core

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"vair/helper/api"
	"vair/helper/validate"

	"vair/internal/link"

	"vair/internal/tunclient"
)

// helperOptions are the limits the helper really passes — see allowedPaths in
// helper/cmd/vair-helper. Duplicated as a literal on purpose: if the helper
// widens what it accepts, this test should keep asserting the narrow set until
// somebody changes it deliberately.
var helperOptions = validate.Options{
	AllowedPathPrefixes: []string{"/usr/lib/vair/rulesets", "/run/vair/rulesets"},
}

// The point of this test: the app builds a TUN configuration, the helper decides
// whether to run it, and the two are written on different sides of a socket. A
// mismatch would otherwise surface as "config rejected" on a user's machine,
// with the app having no idea why.
func TestGeneratedTUNConfigPassesTheHelperValidator(t *testing.T) {
	// The pure sing-box path is for the UDP-family protocols it handles itself;
	// VLESS and friends go through the hybrid path with an xray outbound. Both
	// shapes have to satisfy the helper, so both are generated from a node that
	// actually takes that path — a VLESS node handed to the pure builder
	// produces an empty map, which is a test that proves nothing.
	hy2, err := link.ParseNode("hysteria2://letmein@example.org:443?sni=example.org#udp-test")
	if err != nil {
		t.Fatalf("parse hysteria2: %v", err)
	}

	for _, tc := range []struct {
		name string
		cfg  map[string]interface{}
	}{
		{"pure sing-box", buildSingboxTUNConfig(hy2, tunIfaceName())},
		{"hybrid with xray", buildHybridTUNConfig(tunIfaceName(), "203.0.113.139", 10818)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			raw, err := json.Marshal(tc.cfg)
			if err != nil {
				t.Fatalf("marshal: %v", err)
			}
			if _, err := validate.Config(raw, helperOptions); err != nil {
				t.Errorf("the helper would refuse what we generate: %v\n%s", err, raw)
			}
		})
	}
}

// The settings the adapter exists to change — and the stack, which it leaves
// alone: it is the user's.
func TestAdaptTUNConfigRewritesThePlatformChoices(t *testing.T) {
	cfg := map[string]interface{}{
		"inbounds": []interface{}{
			map[string]interface{}{
				"type":           "tun",
				"interface_name": "vair-1234",
				"stack":          "gvisor",
				"strict_route":   true,
			},
		},
	}
	adaptTUNConfig(cfg)

	in := cfg["inbounds"].([]interface{})[0].(map[string]interface{})
	if in["interface_name"] != "vair0" {
		t.Errorf("interface_name = %v, want vair0 — the validator only accepts our own names", in["interface_name"])
	}
	if in["stack"] != "gvisor" {
		t.Errorf("stack = %v, want the one the configuration asked for (gvisor)", in["stack"])
	}
	if _, ok := in["strict_route"]; ok {
		t.Error("strict_route must be gone: it is a Windows WFP filter, and sing-box warns against combining it with auto_redirect")
	}
	if in["auto_redirect"] != true {
		t.Error("auto_redirect must be on: it is what keeps ICMP and Docker's bridges working")
	}
}

// A rule-set the app can read is handed to the helper and referenced where the
// helper put it — never at the path it came from, which is inside a directory
// the user can rewrite while root's engine is reading it.
func TestResolveRuleSetsStagesTheAppsOwnCopy(t *testing.T) {
	dir := t.TempDir()
	local := filepath.Join(dir, "geosite-ru.srs")
	if err := os.WriteFile(local, []byte("SRS-not-really"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := map[string]interface{}{
		"inbounds": []interface{}{
			map[string]interface{}{"type": "tun", "interface_name": "vair0"},
		},
		"route": map[string]interface{}{
			"rule_set": []interface{}{
				map[string]interface{}{"type": "local", "tag": "geosite-ru", "path": local},
			},
		},
	}

	staged := map[string]int{}
	tunclient.ResolveRuleSets(cfg, func(name string, data []byte) (string, error) {
		staged[name] = len(data)
		return api.RuleSetPath(name), nil
	}, packagedRuleSet)

	if staged["geosite-ru.srs"] != len("SRS-not-really") {
		t.Errorf("the file was not staged with the helper: %v", staged)
	}
	set := cfg["route"].(map[string]interface{})["rule_set"].([]interface{})[0].(map[string]interface{})
	if got := set["path"]; got != "/run/vair/rulesets/geosite-ru.srs" {
		t.Errorf("path = %v, want the staged copy under /run/vair", got)
	}
	raw, _ := json.Marshal(cfg)
	if _, err := validate.Config(raw, helperOptions); err != nil {
		t.Errorf("validator refused the resolved config: %v", err)
	}
}

// A set that is neither readable locally nor shipped in the package is dropped
// rather than left pointing at a file that is not there — sing-box treats a
// dangling local rule_set as fatal, so keeping it would turn a missing country
// list into a tunnel that refuses to start.
func TestResolveRuleSetsDropsWhatItCannotProvide(t *testing.T) {
	cfg := map[string]interface{}{
		"inbounds": []interface{}{
			map[string]interface{}{"type": "tun", "interface_name": "vair0"},
		},
		"route": map[string]interface{}{
			"rule_set": []interface{}{
				map[string]interface{}{"type": "local", "tag": "geosite-zz",
					"path": "/home/user/.local/share/vair/rulesets/geosite-zz.srs"},
			},
		},
	}

	called := false
	tunclient.ResolveRuleSets(cfg, func(name string, _ []byte) (string, error) { called = true; return api.RuleSetPath(name), nil }, packagedRuleSet)

	if called {
		t.Error("nothing should be staged for a file that cannot be read")
	}
	route := cfg["route"].(map[string]interface{})
	if sets, ok := route["rule_set"]; ok {
		t.Errorf("expected the unavailable set to be dropped, got %v", sets)
	}
	raw, _ := json.Marshal(cfg)
	if _, err := validate.Config(raw, helperOptions); err != nil {
		t.Errorf("validator refused the resolved config: %v", err)
	}
}

// A helper that refuses the file must not take the tunnel down with it: the
// packaged copy is the fallback, and only its absence drops the set.
func TestResolveRuleSetsFallsBackWhenStagingFails(t *testing.T) {
	dir := t.TempDir()
	local := filepath.Join(dir, "geoip-ru.srs")
	if err := os.WriteFile(local, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := map[string]interface{}{
		"inbounds": []interface{}{
			map[string]interface{}{"type": "tun", "interface_name": "vair0"},
		},
		"route": map[string]interface{}{
			"rule_set": []interface{}{
				map[string]interface{}{"type": "local", "tag": "geoip-ru", "path": local},
			},
		},
	}

	tunclient.ResolveRuleSets(cfg, func(string, []byte) (string, error) { return "", errors.New("helper said no") }, packagedRuleSet)

	// No package on the machine running this test, so the set is dropped — the
	// point being that it is dropped rather than left pointing into the user's
	// home, which is what the helper would refuse to start on.
	if sets, ok := cfg["route"].(map[string]interface{})["rule_set"]; ok {
		set := sets.([]interface{})[0].(map[string]interface{})
		if p, _ := set["path"].(string); !strings.HasPrefix(p, tunHelperRuleSetDir) {
			t.Errorf("path = %q, want the packaged directory or nothing", p)
		}
	}
}
