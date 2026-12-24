package shell

import (
	"github.com/wailsapp/wails/v3/pkg/application"

	"vair/core"
)

// WindowBackground is the native window + webview background for the current
// theme. It MUST match the app's CSS --bg: during a live resize the compositor
// paints this colour where the webview hasn't caught up yet, so a mismatch
// (always-dark on a light theme) flashes black bands at the edges.
func WindowBackground() application.RGBA {
	// The user's own window colour, when they set one (core/theme.go).
	if r, g, b, ok := core.UIBackground(); ok {
		return application.NewRGB(r, g, b)
	}
	if core.UITheme() == "light" {
		return application.NewRGB(244, 244, 245) // #f4f4f5 — light --bg
	}
	return application.NewRGB(12, 12, 12) // #0c0c0c — dark --bg
}

// ApplyWindowTheme re-syncs live windows' native backgrounds to the theme: the
// main one and the AUTO panel's (called when the theme changes, and by the
// tray's "Reset appearance").
func ApplyWindowTheme() {
	if theApp == nil {
		return
	}
	bg := WindowBackground()
	for _, w := range theApp.Window.GetAll() {
		w.SetBackgroundColour(bg)
	}
}
