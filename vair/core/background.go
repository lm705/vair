package core

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"image"
	_ "image/jpeg" // the picture is a JPEG: the window re-encodes what the user picks
	"os"
	"path/filepath"
	"strings"

	"vair/internal/osutil"
)

// The window's background picture: one for both base themes, behind the main
// window's panels. The window shrinks the picture the user picks to at most
// 2560 pixels and re-encodes it as a JPEG before it gets here, which also
// leaves out what the photo carried besides its pixels — the place it was
// taken, the camera, the date. The copy lives in the data folder; the
// settings hold only a mark of which picture it is, so every window (the web
// interface's too) knows when to fetch it again.

const (
	bgFileName      = "background.jpg"
	bgDataURLPrefix = "data:image/jpeg;base64,"
	// A 2560-pixel JPEG is well under this; the limit stops a window that did
	// not shrink the picture from filling the disk or the memory.
	maxBackgroundBytes = 8 << 20
	maxBackgroundSide  = 8192

	// What the first picture starts with: the window's colour laid over the
	// picture, how solid the panels are, and how blurred the picture is under
	// them (the picture itself stays sharp). BgPanels 0 is "never set"; a
	// later picture keeps what the user made of the earlier one.
	defaultBgDim    = 40
	defaultBgPanels = 70
	defaultBgBlur   = 16
	maxBgBlur       = 40
)

func backgroundPath() string { return filepath.Join(osutil.DataDir(), bgFileName) }

// sanitizeBackground keeps the picture's settings in range. The mark of which
// picture is there is the program's own (SetBackgroundImage), so a save or an
// import carries the current one, not whatever the window or the file had.
func sanitizeBackground(s *AppSettings, cur AppSettings) {
	s.BgImage = cur.BgImage
	s.BgDim = clampInt(s.BgDim, 0, 90)
	if s.BgPanels != 0 {
		s.BgPanels = clampInt(s.BgPanels, 30, 100)
	}
	s.BgBlur = clampInt(s.BgBlur, 0, maxBgBlur)
	s.BgControls = clampInt(s.BgControls, 0, 100)
}

func clampInt(v, lo, hi int) int {
	if v < lo {
		return lo
	}
	if v > hi {
		return hi
	}
	return v
}

// decodeBackground checks a picture as the window sends it: a JPEG data URL
// of a sane size whose pixels can be read.
func decodeBackground(dataURL string) ([]byte, error) {
	if !strings.HasPrefix(dataURL, bgDataURLPrefix) {
		return nil, errors.New("the picture is not a JPEG")
	}
	enc := dataURL[len(bgDataURLPrefix):]
	if base64.StdEncoding.DecodedLen(len(enc)) > maxBackgroundBytes+3 {
		return nil, errors.New("the picture is too large")
	}
	data, err := base64.StdEncoding.DecodeString(enc)
	if err != nil {
		return nil, errors.New("the picture could not be read")
	}
	if len(data) == 0 || len(data) > maxBackgroundBytes {
		return nil, errors.New("the picture is too large")
	}
	cfg, format, err := image.DecodeConfig(bytes.NewReader(data))
	if err != nil || format != "jpeg" {
		return nil, errors.New("the picture could not be read")
	}
	if cfg.Width <= 0 || cfg.Height <= 0 || cfg.Width > maxBackgroundSide || cfg.Height > maxBackgroundSide {
		return nil, errors.New("the picture is too large")
	}
	return data, nil
}

// SetBackgroundImage keeps the picture the window sends and puts it behind
// the main window. The first picture starts from the default dimming and
// panels.
func SetBackgroundImage(dataURL string) (AppSettings, error) {
	data, err := decodeBackground(dataURL)
	if err != nil {
		return GetSettings(), err
	}
	if err := osutil.WriteFileDurable(backgroundPath(), data, 0o600); err != nil {
		vlog("error", "appearance: the background picture could not be saved: %v", err)
		return GetSettings(), errors.New("the picture could not be saved")
	}
	sum := sha256.Sum256(data)
	settingsMu.Lock()
	if appSettings.BgPanels == 0 {
		appSettings.BgDim, appSettings.BgPanels, appSettings.BgBlur = defaultBgDim, defaultBgPanels, defaultBgBlur
	}
	appSettings.BgImage = hex.EncodeToString(sum[:6])
	s := appSettings
	settingsMu.Unlock()
	saveSettings()
	broadcastSettings(s)
	vlog("info", "appearance: a background picture is set")
	return s, nil
}

// ClearBackgroundImage takes the picture away and deletes the copy.
func ClearBackgroundImage() AppSettings {
	settingsMu.Lock()
	had := appSettings.BgImage != ""
	appSettings.BgImage = ""
	s := appSettings
	settingsMu.Unlock()
	if err := os.Remove(backgroundPath()); err != nil && !os.IsNotExist(err) {
		vlog("warn", "appearance: the background picture could not be deleted: %v", err)
	}
	if had {
		saveSettings()
		broadcastSettings(s)
		vlog("info", "appearance: the background picture is removed")
	}
	return s
}

// BackgroundImage is the picture as a data URL for the window, "" with none.
func BackgroundImage() string {
	settingsMu.RLock()
	set := appSettings.BgImage != ""
	settingsMu.RUnlock()
	if !set {
		return ""
	}
	data, err := os.ReadFile(backgroundPath())
	if err != nil || len(data) == 0 || len(data) > maxBackgroundBytes {
		return ""
	}
	return bgDataURLPrefix + base64.StdEncoding.EncodeToString(data)
}
