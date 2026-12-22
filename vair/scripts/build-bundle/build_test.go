package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"testing"

	"vair/helper/zapret"
)

// TestBuildAndVerify builds the committed bundle source and takes it through
// the same path the privileged helper does — sign, verify the signature over
// the manifest's exact bytes, then unpack. A throwaway key stands in for the
// bundle key, so this checks the pipeline, not a particular key. Build itself
// already unpacks as a self-check; this adds the signature round-trip the
// helper's Verify performs, including the manifest's own sanity gate.
func TestBuildAndVerify(t *testing.T) {
	m, _, err := Build("../../bundle/src", "")
	if err != nil {
		t.Fatalf("Build: %v", err)
	}

	manifestBytes, err := json.Marshal(m)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	sig := base64.StdEncoding.EncodeToString(ed25519.Sign(priv, manifestBytes))

	got, err := zapret.VerifyWith(base64.StdEncoding.EncodeToString(pub), manifestBytes, sig)
	if err != nil {
		t.Fatalf("VerifyWith: %v", err)
	}
	if got.Version != m.Version {
		t.Errorf("version: got %q, want %q", got.Version, m.Version)
	}
	if len(got.Presets) == 0 {
		t.Fatal("manifest defines no presets")
	}
	if _, ok := got.Preset("general"); !ok {
		t.Errorf("preset %q missing from the built bundle", "general")
	}
	// The VPN servers' strategies, with Auto first (what an unset choice gets)
	// and the notices they ship under.
	if len(got.VPN) == 0 || got.VPN[0].ID != "auto" {
		t.Errorf("VPN strategies %+v, want Auto first", got.VPN)
	}
	for _, f := range []string{"licenses/igareck.txt", "licenses/GPL-3.0.txt"} {
		if _, ok := got.Files[f]; !ok {
			t.Errorf("the bundle lacks %s", f)
		}
	}

	// A single flipped byte in the manifest must fail the signature.
	bad := append([]byte(nil), manifestBytes...)
	bad[len(bad)/2] ^= 0x01
	if _, err := zapret.VerifyWith(base64.StdEncoding.EncodeToString(pub), bad, sig); err == nil {
		t.Error("a tampered manifest verified, want failure")
	}
}
