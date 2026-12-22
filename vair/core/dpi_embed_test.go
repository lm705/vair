package core

import (
	"os"
	"testing"
)

// The embedded bundle feeds the DPI settings screen before anything is staged,
// so the presets it offers have to survive the parse. This reads the committed
// embedded manifest (the one the Windows build compiles in) and checks that
// embeddedDPIManifest returns its version and presets.
func TestEmbeddedDPIManifest(t *testing.T) {
	mf, err := os.ReadFile("../bundle/embed/zapret.json")
	if err != nil {
		t.Fatalf("read embedded manifest: %v", err)
	}
	SetEmbeddedDPIBundle(mf, nil, nil)
	t.Cleanup(func() { SetEmbeddedDPIBundle(nil, nil, nil) })

	m := embeddedDPIManifest()
	if m.Version == "" {
		t.Fatal("embedded manifest has no version")
	}
	if len(m.Presets) == 0 {
		t.Fatal("embedded manifest offers no presets")
	}
	var found bool
	for _, p := range m.Presets {
		if p.ID == "general" {
			found = true
			if p.Name["en"] == "" {
				t.Errorf("preset %q has no English name", p.ID)
			}
		}
	}
	if !found {
		t.Errorf("preset %q not in the embedded manifest", "general")
	}
}
