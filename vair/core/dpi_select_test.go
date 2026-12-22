package core

import (
	"os"
	"testing"

	"vair/helper/api"
)

// The embedded bundle must mark a default service, or a fresh install turns DPI
// on with nothing selected and the helper refuses the start.
func TestDPIDefaultServiceInEmbeddedManifest(t *testing.T) {
	mf, err := os.ReadFile("../bundle/embed/zapret.json")
	if err != nil {
		t.Fatalf("read embedded manifest: %v", err)
	}
	SetEmbeddedDPIBundle(mf, nil, nil)
	t.Cleanup(func() { SetEmbeddedDPIBundle(nil, nil, nil) })

	var fs *api.DPIItem
	m := embeddedDPIManifest()
	for i := range m.Services {
		if m.Services[i].ID == "discord" {
			fs = &m.Services[i]
		}
	}
	if fs == nil {
		t.Fatal("embedded manifest has no discord service")
	}
	if !fs.Default {
		t.Error("discord is not marked default — DPI would start with nothing selected")
	}
}

// embeddedBundleWanted decides whether the shipped bundle replaces the staged
// one. The bug a tester hit: an older bundle left by an earlier install was kept,
// so the new build's default-service flag never reached the helper.
func TestEmbeddedBundleWanted(t *testing.T) {
	cases := []struct {
		staged, embedded string
		want             bool
	}{
		{"", "2026.11.06-dev4", true},                 // nothing staged → stage the embedded
		{"2026.11.02-dev2", "2026.11.06-dev4", true},  // older staged → upgrade (the bug)
		{"2026.11.06-dev3", "2026.11.06-dev4", true},  // older same day → upgrade
		{"2026.11.06-dev4", "2026.11.06-dev4", false}, // same → keep
		{"2026.12.01", "2026.11.06-dev4", false},      // newer channel bundle → no downgrade
		{"2026.11.06-dev4", "", false},                // build ships no embedded bundle → keep
		// Versions are no longer compared as plain strings, which got these wrong:
		{"2026.11.09-dev5", "2026.11.09-dev10", true}, // dev10 is newer than dev5
		{"2026.11.09-dev5", "2026.11.09", true},       // the release follows its dev builds
		{"2026.11.09", "2026.11.09-dev5", false},      // and is not replaced by one
	}
	for _, c := range cases {
		if got := embeddedBundleWanted(c.staged, c.embedded); got != c.want {
			t.Errorf("embeddedBundleWanted(%q, %q) = %v, want %v", c.staged, c.embedded, got, c.want)
		}
	}
}

// dpiSelection must keep "never chosen" (nil) distinct from "chose nothing"
// ([]): the first lets the caller substitute the bundle defaults, the second is
// a deliberate clear that must stay empty. A plain append flattens both to nil.
func TestDPISelectionPreservesUnsetVsEmpty(t *testing.T) {
	settingsMu.Lock()
	saved := appSettings.DPIServices
	settingsMu.Unlock()
	t.Cleanup(func() {
		settingsMu.Lock()
		appSettings.DPIServices = saved
		settingsMu.Unlock()
	})
	set := func(v []string) {
		settingsMu.Lock()
		appSettings.DPIServices = v
		settingsMu.Unlock()
	}

	set(nil)
	if _, s, _, _ := dpiSelection(); s != nil {
		t.Errorf("unset services became %v, want nil (so the caller can default them)", s)
	}
	set([]string{})
	if _, s, _, _ := dpiSelection(); s == nil {
		t.Error("an explicit empty selection became nil — a deliberate clear would re-default")
	}
	set([]string{"discord"})
	if _, s, _, _ := dpiSelection(); len(s) != 1 || s[0] != "discord" {
		t.Errorf("selection came back as %v, want [discord]", s)
	}
}

// TestReconcileDPISelectionAgainstBundle locks the upgrade fix: a preset or
// service saved against an older bundle must not block the start — the preset
// falls back to a valid one, stale service ids are dropped, and an all-stale
// selection defaults rather than starting with an empty hostlist.
func TestReconcileDPISelectionAgainstBundle(t *testing.T) {
	m := api.DPIManifest{
		Presets:  []api.DPIItem{{ID: "general"}, {ID: "split"}},
		Services: []api.DPIItem{{ID: "discord"}, {ID: "youtube"}},
	}
	if got := reconcileDPIPreset("test", m); got != "general" {
		t.Errorf("stale preset reconciled to %q, want general (the first offered)", got)
	}
	if got := reconcileDPIPreset("split", m); got != "split" {
		t.Errorf("a valid preset changed to %q, want split", got)
	}
	if got := reconcileDPIPreset("test", api.DPIManifest{}); got != "" {
		t.Errorf("preset with no bundle presets = %q, want empty", got)
	}
	if got := reconcileDPIServices([]string{"flowseal"}, m); got != nil {
		t.Errorf("an all-stale selection = %v, want nil so the caller defaults it", got)
	}
	if got := reconcileDPIServices([]string{"youtube", "flowseal"}, m); len(got) != 1 || got[0] != "youtube" {
		t.Errorf("mixed selection = %v, want [youtube]", got)
	}
	if got := reconcileDPIServices(nil, m); got != nil {
		t.Errorf("never-chosen (nil) = %v, want nil", got)
	}
	if got := reconcileDPIServices([]string{}, m); got == nil || len(got) != 0 {
		t.Errorf("a cleared ([]) selection = %v, want it to stay empty", got)
	}
}
