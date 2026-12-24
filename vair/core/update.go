package core

import (
	"errors"
	"os"
	"sync/atomic"
	"time"

	"vair/internal/selfupdate"
)

// When the program looks for an update of itself, and what it tells the window;
// the manifest, its signature, the download and the swap are
// internal/selfupdate's.

// UpdateInfo is what the update check returns to the UI.
type UpdateInfo struct {
	Current   string `json:"current"`
	Latest    string `json:"latest,omitempty"`
	Available bool   `json:"available"`
	// Notify is Available AND the user hasn't picked "don't show again" for
	// this (or a newer) version — drives the startup banner.
	Notify bool   `json:"notify,omitempty"`
	Notes  string `json:"notes,omitempty"`
	Error  string `json:"error,omitempty"`
	// DownloadURL is the artifact for THIS platform, when the manifest names
	// one. Exposed (unlike asset below) because the UI links to it where it
	// cannot install the update itself — a packaged Linux build sends the user
	// to the .deb rather than to a page to hunt through.
	DownloadURL string `json:"download_url,omitempty"`
	// asset is not exposed to the UI — apply re-fetches the manifest so the
	// client can't point the updater elsewhere.
	asset selfupdate.File
}

// CheckForUpdate fetches the manifest (with fallback) and reports whether a
// newer build is available.
func CheckForUpdate() UpdateInfo {
	info := UpdateInfo{Current: appVersion}
	man, err := selfupdate.Fetch(ownHTTPClient(15 * time.Second))
	if err != nil {
		info.Error = err.Error()
		if errors.Is(err, selfupdate.ErrUnverified) {
			// Deliberately not phrased as tampering. A freshly published
			// manifest and its signature are cached separately by the CDN, so
			// for a few minutes after every release this is what an honest
			// update looks like. The log line above says which URL it was.
			info.Error = "update information is not available yet — try again in a few minutes"
		}
		return info
	}
	info.Latest = man.Version
	info.Notes = man.Notes
	if a, ok := man.FileFor(platformCaps().SelfUpdate); ok {
		info.asset = a
		info.DownloadURL = a.URL
	}
	info.Available = selfupdate.Newer(man.Version, appVersion)
	if info.Available {
		settingsMu.RLock()
		dismissed := appSettings.UpdateDismissedVersion
		settingsMu.RUnlock()
		info.Notify = dismissed == "" || selfupdate.Newer(man.Version, dismissed)
	}
	return info
}

// DismissUpdateVersion records "don't show again" for the given version so the
// startup banner stays hidden until something strictly newer ships.
func DismissUpdateVersion(version string) {
	if version == "" {
		return
	}
	settingsMu.Lock()
	appSettings.UpdateDismissedVersion = version
	settingsMu.Unlock()
	saveSettings()
}

// broadcastUpdate pushes an update_status event (state ∈ checking / downloading
// / verifying / ready / error / uptodate) with an optional percent + message.
func broadcastUpdate(stateStr, msg string, pct int) {
	state.broadcast(SSEEvent{Type: "update_status", Payload: map[string]interface{}{
		"state": stateStr, "msg": msg, "pct": pct,
	}, Lossy: stateStr == "downloading"})
}

// updateRunning guards against two concurrent update attempts.
var updateRunning atomic.Bool

// RunUpdate re-checks the manifest, downloads the new exe (through the tunnel
// when connected), verifies its SHA-256, and hands off to the platform
// replace-and-relaunch. Progress streams via "update_status" events. Run in a
// goroutine. The SHA check is mandatory.
func RunUpdate() {
	if !updateRunning.CompareAndSwap(false, true) {
		return
	}
	defer updateRunning.Store(false)
	fail := func(why string) {
		vlog("warning", "update: %s", why)
		broadcastUpdate("error", why, 0)
	}

	// Refuse before downloading anything on a platform that cannot install it.
	// Without this the Linux path downloaded a WINDOWS .exe, wrote it next to
	// the binary as <exe>.new, called a no-op swap and reported success — a fake
	// update, plus a stray file, plus a user who now believes they are on the
	// new version.
	if reason := selfupdate.Blocked(installKind()); reason != "" {
		fail(reason)
		return
	}

	broadcastUpdate("checking", "", 0)
	info := CheckForUpdate()
	if info.Error != "" {
		fail(info.Error)
		return
	}
	if !info.Available {
		broadcastUpdate("uptodate", "", 0)
		return
	}
	if info.asset.URL == "" || info.asset.SHA256 == "" {
		fail("update manifest is missing the download URL or checksum")
		return
	}
	exe, err := os.Executable()
	if err != nil {
		fail(err.Error())
		return
	}
	newPath := exe + ".new"

	progress := func(stage string, pct int) { broadcastUpdate(stage, info.Latest, pct) }
	if err := selfupdate.Download(ownHTTPClient(3*time.Hour), info.asset, newPath, progress); err != nil {
		fail(err.Error())
		return
	}

	vlog("info", "update: %s downloaded and checked, restarting", info.Latest)
	broadcastUpdate("ready", info.Latest, 100)
	if err := selfupdate.ReplaceAndRelaunch(newPath, shutdownForRestart); err != nil {
		os.Remove(newPath)
		fail("could not apply update: " + err.Error())
		return
	}
	// The process is on its way out; nothing runs past here on success.
}
