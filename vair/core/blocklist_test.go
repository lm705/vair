package core

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"vair/internal/link"
)

func TestBlocklistURLsMigrationAndMerge(t *testing.T) {
	settingsMu.Lock()
	saved := appSettings
	settingsMu.Unlock()
	savedBin := binDir
	defer func() {
		settingsMu.Lock()
		appSettings = saved
		settingsMu.Unlock()
		binDir = savedBin
	}()

	// Legacy single URL, new list empty → falls back to the single URL.
	settingsMu.Lock()
	appSettings.BlocklistURL = "http://legacy/list.txt"
	appSettings.BlocklistURLs = nil
	appSettings.BlocklistURLsDisabled = false
	settingsMu.Unlock()
	if got := appSettings.blocklistURLs(); !reflect.DeepEqual(got, []string{"http://legacy/list.txt"}) {
		t.Fatalf("legacy fallback: %v", got)
	}

	// New list set → wins over the legacy single URL.
	settingsMu.Lock()
	appSettings.BlocklistURLs = []string{"http://a/x.txt", "  ", "http://b/y.txt"}
	settingsMu.Unlock()
	if got := appSettings.blocklistURLs(); !reflect.DeepEqual(got, []string{"http://a/x.txt", "http://b/y.txt"}) {
		t.Fatalf("list wins + trims: %v", got)
	}

	// Disabled → nil regardless.
	settingsMu.Lock()
	appSettings.BlocklistURLsDisabled = true
	settingsMu.Unlock()
	if got := appSettings.blocklistURLs(); got != nil {
		t.Fatalf("disabled must be nil: %v", got)
	}
	settingsMu.Lock()
	appSettings.BlocklistURLsDisabled = false
	appSettings.RoutingMode = "bypass_countries" // a mode that uses the lists
	settingsMu.Unlock()

	// Per-URL cache files merge; a removed URL's stale file is ignored.
	dir := t.TempDir()
	binDir = dir
	writeList := func(url, body string) {
		if err := os.WriteFile(customBlocklistPathFor(url), []byte(body), 0644); err != nil {
			t.Fatal(err)
		}
	}
	writeList("http://a/x.txt", "a1.com\na2.com\n")
	writeList("http://b/y.txt", "b1.com\n")
	writeList("http://removed/z.txt", "stale.com\n") // not in the current list
	sites := func() []string {
		for _, r := range xrayRoutingForProxy()["rules"].([]interface{}) {
			if d, _ := r.(map[string]interface{})["domain"].([]string); len(d) > 0 && d[0] == "domain:a1.com" {
				return d
			}
		}
		return nil
	}
	want := []string{"domain:a1.com", "domain:a2.com", "domain:b1.com"}
	if got := sites(); !reflect.DeepEqual(got, want) {
		t.Fatalf("merge = %v, want %v (stale file must be ignored)", got, want)
	}
	// Distinct URLs must map to distinct cache files.
	if customBlocklistPathFor("http://a/x.txt") == customBlocklistPathFor("http://b/y.txt") {
		t.Fatal("distinct URLs collided on the same cache file")
	}
}

// The first connection with a new "through VPN" list has to have the list in
// its routing: the list is fetched before the rules are written, not after.
func TestTheFirstConnectionHasTheURLList(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Write([]byte("listed.example\n")) //nolint:errcheck
	}))
	defer srv.Close()
	settingsMu.Lock()
	saved := appSettings
	settingsMu.Unlock()
	savedBin, savedRS := binDir, ruleSetDir
	t.Cleanup(func() {
		settingsMu.Lock()
		appSettings = saved
		settingsMu.Unlock()
		binDir, ruleSetDir = savedBin, savedRS
	})
	hy2, err := link.ParseNode("hy2://pw@192.0.2.1:443?sni=a.com")
	if err != nil {
		t.Fatal(err)
	}
	vless, err := link.ParseNode("vless://" + e26UUID + "@192.0.2.1:443?security=tls&sni=a.com")
	if err != nil {
		t.Fatal(err)
	}
	builds := map[string]func() map[string]interface{}{
		"sing-box proxy": func() map[string]interface{} {
			return buildSingboxProxyConfig(hy2, 1, 2)["route"].(map[string]interface{})
		},
		"sing-box TUN": func() map[string]interface{} {
			return buildSingboxTUNConfig(hy2, "vair0")["route"].(map[string]interface{})
		},
		"sing-box proxy chain": func() map[string]interface{} {
			return buildSingboxChainProxyConfig([]*link.Node{vless, hy2}, 1, 2)["route"].(map[string]interface{})
		},
		"xray proxy": func() map[string]interface{} {
			return buildXrayConfigForNode(vless, 1, 2)["routing"].(map[string]interface{})
		},
	}
	for _, mode := range []string{"only_blocked", "only_blocked_cn", "only_selected", "bypass_countries"} {
		for name, route := range builds {
			t.Run(mode+"/"+name, func(t *testing.T) {
				dir := t.TempDir()
				binDir, ruleSetDir = dir, ""
				// The mode's own lists are here and fresh: only the URL is new.
				for _, defs := range [][]ruRuleSetDef{ruBlockedRuleSetDefs, cnBlockedListDefs, countryRuleSetDefs("ru")} {
					for _, d := range defs {
						if err := os.WriteFile(filepath.Join(dir, d.file), []byte("x"), 0o644); err != nil {
							t.Fatal(err)
						}
					}
				}
				settingsMu.Lock()
				appSettings.RoutingMode = mode
				appSettings.BypassCountries = []string{"ru"}
				appSettings.BlocklistURLs = []string{srv.URL + "/" + mode + "/" + strings.ReplaceAll(name, " ", "-")}
				appSettings.BlocklistURLsDisabled = false
				settingsMu.Unlock()
				if blob := flatten(route()); !strings.Contains(blob, "listed.example") {
					t.Errorf("the list is not in the first configuration's routing: %s", blob)
				}
			})
		}
	}
}
