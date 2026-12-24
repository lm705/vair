package core

import (
	"reflect"
	"testing"
)

// Only known themes and plain colours for known roles reach the window: a CSS
// variable may hold anything, a url() included.
func TestSanitizeTheme(t *testing.T) {
	s := AppSettings{Appearance: map[string]Appearance{
		"dark":  {Surface: "night", Preset: "rose", Colors: map[string]string{"accent": "#5EEAD4", "proxy": "url(x)", "bogus": "#ffffff", "tun": "#fff"}},
		"light": {Preset: "oled"},
		"other": {Preset: "vair"},
	}}
	sanitizeTheme(&s)
	want := map[string]Appearance{"dark": {Surface: "night", Preset: "rose", Colors: map[string]string{"accent": "#5eead4"}}}
	if !reflect.DeepEqual(s.Appearance, want) {
		t.Errorf("appearance = %+v, want %+v", s.Appearance, want)
	}
	// The table's roles take colours too, and transports and security may be
	// "multi" — each mark its own colour — where no other role may.
	s = AppSettings{Appearance: map[string]Appearance{
		"light": {Preset: "ink", Colors: map[string]string{"transport": "MULTI", "security": "#123ABC", "speed": "multi", "ping_fast": "#00ff00"}},
	}}
	sanitizeTheme(&s)
	want = map[string]Appearance{"light": {Preset: "ink", Colors: map[string]string{"transport": "multi", "security": "#123abc", "ping_fast": "#00ff00"}}}
	if !reflect.DeepEqual(s.Appearance, want) {
		t.Errorf("table roles = %+v, want %+v", s.Appearance, want)
	}
	// A background chosen as a ready theme moves to the background; the
	// user's own background colour wins over a ready one, and a colour that is
	// not plain hex is dropped.
	s = AppSettings{Appearance: map[string]Appearance{
		"dark":  {Preset: "graphite"},
		"light": {Surface: "warm", Bg: "#F0E8D8", Preset: "ink-red"},
	}}
	sanitizeTheme(&s)
	want = map[string]Appearance{
		"dark":  {Surface: "graphite"},
		"light": {Bg: "#f0e8d8", Preset: "ink-red"},
	}
	if !reflect.DeepEqual(s.Appearance, want) {
		t.Errorf("backgrounds = %+v, want %+v", s.Appearance, want)
	}
	s = AppSettings{Appearance: map[string]Appearance{"dark": {Bg: "red;}"}}}
	sanitizeTheme(&s)
	if s.Appearance != nil {
		t.Errorf("a background that is not a colour was kept: %+v", s.Appearance)
	}
	// The base's own theme and no colours say nothing.
	s = AppSettings{Appearance: map[string]Appearance{"dark": {Preset: "vair"}}}
	sanitizeTheme(&s)
	if s.Appearance != nil {
		t.Errorf("an empty choice was kept: %+v", s.Appearance)
	}
}

// The native window paints the ready theme's background.
func TestUIBackground(t *testing.T) {
	settingsMu.Lock()
	prev := appSettings
	appSettings.Theme = "dark"
	appSettings.Appearance = map[string]Appearance{"dark": {Surface: "night"}}
	settingsMu.Unlock()
	t.Cleanup(func() { settingsMu.Lock(); appSettings = prev; settingsMu.Unlock() })
	if r, g, b, ok := UIBackground(); !ok || [3]uint8{r, g, b} != [3]uint8{13, 20, 36} {
		t.Errorf("night background = %d,%d,%d %v", r, g, b, ok)
	}
	// The user's own background, and one chosen as a ready theme before.
	settingsMu.Lock()
	appSettings.Appearance = map[string]Appearance{"dark": {Bg: "#102030"}}
	settingsMu.Unlock()
	if r, g, b, ok := UIBackground(); !ok || [3]uint8{r, g, b} != [3]uint8{16, 32, 48} {
		t.Errorf("own background = %d,%d,%d %v", r, g, b, ok)
	}
	settingsMu.Lock()
	appSettings.Appearance = map[string]Appearance{"dark": {Preset: "oled"}}
	settingsMu.Unlock()
	if r, g, b, ok := UIBackground(); !ok || [3]uint8{r, g, b} != [3]uint8{0, 0, 0} {
		t.Errorf("old oled background = %d,%d,%d %v", r, g, b, ok)
	}
	// A colour theme does not touch the background.
	settingsMu.Lock()
	appSettings.Appearance = map[string]Appearance{"dark": {Preset: "rose"}}
	settingsMu.Unlock()
	if _, _, _, ok := UIBackground(); ok {
		t.Error("a colour theme reported a background")
	}
	settingsMu.Lock()
	appSettings.Appearance = nil
	settingsMu.Unlock()
	if _, _, _, ok := UIBackground(); ok {
		t.Error("the base's own theme reported a background of its own")
	}
}
