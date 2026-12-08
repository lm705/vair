package core

import (
	"encoding/json"
	"regexp"
	"strconv"
	"strings"
)

// The window's colours. Every colour is a CSS variable, and the two base
// themes — dark and light — are two sets of values for them. Over each base
// the user picks, each on its own, a background (its window, panels, lines and
// text: a ready one, or worked out of a colour of the user's), a colour theme
// (in colour or mono, for the roles) and, if they like, an own colour for each
// role — the accent, the three modes, the DPI bypass, success, errors,
// warnings and the table's marks (protocols, transports, security, pings,
// speed and traffic). A colour of the user's wins over the theme's, and a
// colour theme never touches the background. The window works every variable
// a role touches out of the one colour (theme.ts): PROXY's colour is its mode
// button, its connection bar and its connected row at once. This file keeps
// the choices sane, tells the native window its background, and puts
// everything back from the tray.

// Appearance is what the user chose over one base: a background (a ready one,
// Surface, or one worked out of the user's colour, Bg — the window colour it
// works out to), a colour theme (Preset) and own colours by role. A colour
// theme never touches the background.
type Appearance struct {
	Surface string            `json:"surface,omitempty"`
	Bg      string            `json:"bg,omitempty"`
	Preset  string            `json:"preset,omitempty"`
	Colors  map[string]string `json:"colors,omitempty"`
}

// themeSurfaces are the ready backgrounds of each base and their window
// colour — what the native window paints while a resize catches up. The rest
// of each lives in the window (theme.ts).
var themeSurfaces = map[string]map[string]string{
	"dark": {
		"vair": "#0c0c0c", "oled": "#000000", "graphite": "#1b1d21", "night": "#0d1424",
		"deepsea": "#0a1418", "pine": "#0c140f", "plum": "#1a1016",
	},
	"light": {
		"vair": "#f4f4f5", "warm": "#f5f1e8", "cool": "#eef2f7",
		"paleblue": "#eef5fb", "palegreen": "#eff7f1", "palepink": "#fbf1f5",
	},
}

// themePresets are the colour themes of each base, in colour and mono.
var themePresets = map[string]map[string]bool{
	"dark": {
		"vair": true, "rose": true, "ocean": true, "forest": true, "red": true,
		"mono": true, "mono-blue": true, "mono-green": true, "mono-amber": true, "mono-pink": true, "mono-red": true,
	},
	"light": {
		"vair": true, "rose": true, "sky": true, "mint": true, "red": true,
		"ink": true, "ink-blue": true, "ink-green": true, "sepia": true, "wine": true, "ink-red": true,
	},
}

// themeRoles are the colours the user may set.
var themeRoles = map[string]bool{
	"accent": true, "proxy": true, "tun": true, "dpi": true,
	"success": true, "error": true, "warn": true,
	"protocol": true, "transport": true, "security": true, "ping_fast": true, "ping_slow": true, "speed": true, "traffic": true,
}

// themeMultiRoles may also be "multi": each mark its own colour, the base's
// way — what takes a theme's one colour for them back.
var themeMultiRoles = map[string]bool{"protocol": true, "transport": true, "security": true}

// hexColourRE is a colour as the picker gives it. Nothing else reaches the
// stylesheet: a value is set into a CSS variable, and a variable may hold
// anything, a url() included.
var hexColourRE = regexp.MustCompile(`^#[0-9a-fA-F]{6}$`)

// themeBase is a base's name, anything else read as dark.
func themeBase(b string) string {
	if b == "light" {
		return "light"
	}
	return "dark"
}

// sanitizeTheme keeps the choices the window can use.
func sanitizeTheme(s *AppSettings) {
	out := map[string]Appearance{}
	for base, a := range s.Appearance {
		presets, ok := themePresets[base]
		if !ok {
			continue
		}
		clean := Appearance{}
		// A background chosen as a ready theme, before the background was a
		// setting of its own, moves to where it belongs now.
		if _, ok := themeSurfaces[base][a.Preset]; ok && !presets[a.Preset] && a.Surface == "" {
			a.Surface = a.Preset
		}
		if presets[a.Preset] && a.Preset != "vair" {
			clean.Preset = a.Preset
		}
		if bg := strings.ToLower(strings.TrimSpace(a.Bg)); hexColourRE.MatchString(bg) {
			clean.Bg = bg
		} else if _, ok := themeSurfaces[base][a.Surface]; ok && a.Surface != "vair" {
			clean.Surface = a.Surface
		}
		for role, v := range a.Colors {
			v = strings.ToLower(strings.TrimSpace(v))
			if themeRoles[role] && (hexColourRE.MatchString(v) || (v == "multi" && themeMultiRoles[role])) {
				if clean.Colors == nil {
					clean.Colors = map[string]string{}
				}
				clean.Colors[role] = v
			}
		}
		if clean.Preset != "" || clean.Surface != "" || clean.Bg != "" || clean.Colors != nil {
			out[base] = clean
		}
	}
	if len(out) == 0 {
		out = nil
	}
	s.Appearance = out
}

// UIBackground is the window's colour for the current theme when a background
// other than the base's own is chosen; ok is false otherwise, and the base's
// colour stands. A background chosen as a ready theme before it was a setting
// of its own still counts, until the next save moves it.
func UIBackground() (r, g, b uint8, ok bool) {
	settingsMu.RLock()
	base := themeBase(appSettings.Theme)
	a := appSettings.Appearance[base]
	settingsMu.RUnlock()
	if a.Bg != "" {
		return parseHexColour(a.Bg)
	}
	id := a.Surface
	if id == "" {
		id = a.Preset
	}
	hex, known := themeSurfaces[base][id]
	if !known || id == "vair" {
		return 0, 0, 0, false
	}
	return parseHexColour(hex)
}

// parseHexColour reads #rrggbb.
func parseHexColour(v string) (r, g, b uint8, ok bool) {
	v = strings.TrimSpace(v)
	if !hexColourRE.MatchString(v) {
		return 0, 0, 0, false
	}
	n, err := strconv.ParseUint(v[1:], 16, 32)
	if err != nil {
		return 0, 0, 0, false
	}
	return uint8(n >> 16), uint8(n >> 8), uint8(n), true
}

// ThemeSignature changes when anything the window's colours depend on does.
func ThemeSignature(s AppSettings) string {
	base := themeBase(s.Theme)
	b, _ := json.Marshal(s.Appearance[base])
	return base + string(b)
}

// ResetAppearance puts every colour back to the bases' own and takes the
// background picture away — the tray's way back for a window whose colours or
// picture have made it hard to read.
func ResetAppearance() {
	ClearBackgroundImage()
	settingsMu.Lock()
	appSettings.Appearance = nil
	s := appSettings
	settingsMu.Unlock()
	saveSettings()
	broadcastSettings(s)
	vlog("info", "appearance: the colours are the theme's own again (reset from the tray)")
}
