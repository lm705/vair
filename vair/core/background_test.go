package core

import (
	"bytes"
	"encoding/base64"
	"image"
	"image/color"
	"image/jpeg"
	"image/png"
	"strings"
	"testing"
)

func encodedPicture(t *testing.T, w, h int, asPNG bool) string {
	t.Helper()
	img := image.NewRGBA(image.Rect(0, 0, w, h))
	img.Set(0, 0, color.RGBA{R: 200, A: 255})
	var buf bytes.Buffer
	if asPNG {
		if err := png.Encode(&buf, img); err != nil {
			t.Fatal(err)
		}
		return "data:image/png;base64," + base64.StdEncoding.EncodeToString(buf.Bytes())
	}
	if err := jpeg.Encode(&buf, img, nil); err != nil {
		t.Fatal(err)
	}
	return bgDataURLPrefix + base64.StdEncoding.EncodeToString(buf.Bytes())
}

// Only a readable JPEG of a sane size is kept: anything else is refused before
// it reaches the disk or the stylesheet.
func TestDecodeBackground(t *testing.T) {
	if _, err := decodeBackground(encodedPicture(t, 16, 9, false)); err != nil {
		t.Fatalf("a small JPEG was refused: %v", err)
	}
	for name, in := range map[string]string{
		"png":        encodedPicture(t, 16, 9, true),
		"png as jpg": bgDataURLPrefix + strings.TrimPrefix(encodedPicture(t, 16, 9, true), "data:image/png;base64,"),
		"not base64": bgDataURLPrefix + "!!!",
		"empty":      bgDataURLPrefix,
		"css":        `data:image/jpeg;base64,") ; background:url(http://x`,
		"too large":  bgDataURLPrefix + strings.Repeat("A", (maxBackgroundBytes/3+2)*4),
	} {
		if _, err := decodeBackground(in); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// A settings save cannot point the window at another picture, and the
// sliders stay in their ranges.
func TestSanitizeBackground(t *testing.T) {
	s := AppSettings{BgImage: "elsewhere", BgDim: 140, BgPanels: 5, BgBlur: -3, BgControls: 300}
	sanitizeBackground(&s, AppSettings{BgImage: "abc123"})
	if s.BgImage != "abc123" || s.BgDim != 90 || s.BgPanels != 30 || s.BgBlur != 0 || s.BgControls != 100 {
		t.Errorf("got %+v", s)
	}
	s = AppSettings{BgBlur: 99}
	sanitizeBackground(&s, AppSettings{})
	if s.BgBlur != maxBgBlur {
		t.Errorf("blur 99 became %d", s.BgBlur)
	}
	// Panels at 0 are "never set", not "transparent".
	s = AppSettings{}
	sanitizeBackground(&s, AppSettings{})
	if s.BgPanels != 0 {
		t.Errorf("unset panels became %d", s.BgPanels)
	}
}

// Revision 2: a picture still on the old look (55 / 80 / no blur) moves to the
// glass defaults once; values the user chose, and settings with no picture
// ever set, stay as they are.
func TestMigrateBackgroundToGlass(t *testing.T) {
	old := AppSettings{SettingsRev: 1, BgImage: "abc", BgDim: 55, BgPanels: 80}
	migrateSettings(&old)
	if old.BgDim != defaultBgDim || old.BgPanels != defaultBgPanels || old.BgBlur != defaultBgBlur || old.SettingsRev != settingsRev {
		t.Errorf("old defaults: got dim %d panels %d blur %d rev %d", old.BgDim, old.BgPanels, old.BgBlur, old.SettingsRev)
	}
	own := AppSettings{SettingsRev: 1, BgImage: "abc", BgDim: 30, BgPanels: 90, BgBlur: 6}
	migrateSettings(&own)
	if own.BgDim != 30 || own.BgPanels != 90 || own.BgBlur != 6 {
		t.Errorf("own look changed: dim %d panels %d blur %d", own.BgDim, own.BgPanels, own.BgBlur)
	}
	none := AppSettings{SettingsRev: 1}
	migrateSettings(&none)
	if none.BgDim != 0 || none.BgPanels != 0 || none.BgBlur != 0 {
		t.Errorf("no picture ever: dim %d panels %d blur %d", none.BgDim, none.BgPanels, none.BgBlur)
	}
	again := AppSettings{SettingsRev: settingsRev, BgImage: "abc", BgDim: 55, BgPanels: 80}
	migrateSettings(&again)
	if again.BgDim != 55 || again.BgPanels != 80 || again.BgBlur != 0 {
		t.Error("a file at the current revision was changed")
	}
}
