package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func folder(t *testing.T, files map[string]string) string {
	dir := t.TempDir()
	for name, text := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func TestLibrariesWithOneLicenceGoTogether(t *testing.T) {
	got, err := parts([]module{
		{"a v1", folder(t, map[string]string{"LICENSE": "terms\r\n", "main.go": "x"})},
		{"b v2", folder(t, map[string]string{"license.md": "other terms", "NOTICE": "by B"})},
		{"c v3", folder(t, map[string]string{"COPYING": "terms\n"})},
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || strings.Join(got[0].names, ",") != "a v1,c v3" || got[0].text != "terms" {
		t.Errorf("%q", got)
	}
	if !strings.Contains(got[1].text, "other terms") || !strings.Contains(got[1].text, "by B") {
		t.Errorf("%q", got[1].text)
	}
}

func TestALibraryWithoutALicenceStopsIt(t *testing.T) {
	if _, err := parts([]module{{"a v1", folder(t, map[string]string{"NOTICE": "by A"})}}); err == nil || !strings.Contains(err.Error(), "a v1") {
		t.Error(err)
	}
}
