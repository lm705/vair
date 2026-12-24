package dpi

import (
	"os"
	"testing"

	"vair/helper/api"
)

// The embedded bundle must mark a default service, or a fresh install turns DPI
// on with nothing selected and the helper refuses the start.
func TestDPIDefaultServiceInEmbeddedManifest(t *testing.T) {
	mf, err := os.ReadFile("../../bundle/embed/zapret.json")
	if err != nil {
		t.Fatalf("read embedded manifest: %v", err)
	}
	SetEmbeddedBundle(mf, nil, nil)
	t.Cleanup(func() { SetEmbeddedBundle(nil, nil, nil) })

	var fs *api.DPIItem
	m := embeddedManifest()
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

// TestReconcileDPISelectionAgainstBundle locks the upgrade fix: a preset or
// service saved against an older bundle must not block the start — the preset
// falls back to a valid one, stale service ids are dropped, and an all-stale
// selection defaults rather than starting with an empty hostlist.
func TestReconcileDPISelectionAgainstBundle(t *testing.T) {
	m := api.DPIManifest{
		Presets:  []api.DPIItem{{ID: "general"}, {ID: "split"}},
		Services: []api.DPIItem{{ID: "discord"}, {ID: "youtube"}},
	}
	if got := reconcilePreset("test", m); got != "general" {
		t.Errorf("stale preset reconciled to %q, want general (the first offered)", got)
	}
	if got := reconcilePreset("split", m); got != "split" {
		t.Errorf("a valid preset changed to %q, want split", got)
	}
	if got := reconcilePreset("test", api.DPIManifest{}); got != "" {
		t.Errorf("preset with no bundle presets = %q, want empty", got)
	}
	if got := reconcileServices([]string{"flowseal"}, m); got != nil {
		t.Errorf("an all-stale selection = %v, want nil so the caller defaults it", got)
	}
	if got := reconcileServices([]string{"youtube", "flowseal"}, m); len(got) != 1 || got[0] != "youtube" {
		t.Errorf("mixed selection = %v, want [youtube]", got)
	}
	if got := reconcileServices(nil, m); got != nil {
		t.Errorf("never-chosen (nil) = %v, want nil", got)
	}
	if got := reconcileServices([]string{}, m); got == nil || len(got) != 0 {
		t.Errorf("a cleared ([]) selection = %v, want it to stay empty", got)
	}
}
