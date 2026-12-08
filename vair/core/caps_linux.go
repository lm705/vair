package core

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

// isPrivileged reports whether this process can create a TUN device and rewrite
// routes. Under the planned architecture the GUI deliberately runs unprivileged
// and hands that work to a helper daemon, so this normally answers false — and
// that is correct, not a defect. It stays because running the whole app as root
// is a thing users do, and the answer should be truthful when they do.
func isPrivileged() bool { return os.Geteuid() == 0 }

// platformCaps is the Linux baseline. Several fields are false today because the
// feature genuinely isn't implemented yet, not because Linux can't do it; each
// flips as its piece lands, and the UI follows without a frontend change.
//
//   - TUN: needs the privileged helper, and "needs" is measured — the capability
//     is true when we can actually talk to its socket. Not installed reads as
//     tun_block_reason "no_helper", which the UI turns into an install button
//     rather than the "requires admin" it used to claim, because no amount of
//     elevation makes an absent service appear.
//   - SplitTunnel: measured, not assumed. sing-box matches a process on Linux
//     by reading /proc, which needs CAP_SYS_PTRACE + CAP_DAC_READ_SEARCH
//     — those arrive with the helper, and so does TUN mode, which is the only
//     mode the rules apply in. Verified end to end rather than reasoned about:
//     with "curl" in the list, curl exits on the local address while wget and
//     python go through the tunnel. ProcessPicker is separate and always true —
//     reading /proc needs no privilege at all.
//   - Autostart / DeepLinkToggle: real, and both are plain files under the
//     user's config tree rather than anything privileged.
//   - SystemProxy: detected at runtime, not fixed — a GNOME box drives
//     gsettings, a Plasma box kioslaverc, and a bare window manager gets
//     neither. Even where it works it reaches far less than the Windows switch
//     does (GIO/KIO apps and browsers set to "use system settings", and nothing
//     that reads http_proxy from its environment), which is why the backend
//     NAME is reported and not just a boolean.
//   - QRScreen: Wayland forbids arbitrary screen capture; it needs the
//     xdg-desktop-portal ScreenCast path. Scanning a QR from a FILE is
//     unaffected and stays available.
//   - OpenFolder: true — xdg-open handles both the data folder and outbound
//     links, and xdg-utils is a package dependency so it is always there.
//   - FirewallRules: opening a port needs root, which the GUI does not have. The
//     UI shows the command instead of pretending.
//   - SelfUpdate: names how this copy was INSTALLED, which decides what an
//     update could ever do to it. Applying one is a separate matter — today
//     only "inplace" is implemented, and Linux is never that.
func platformCaps() Capabilities {
	b := sysProxy()
	return Capabilities{
		TUN:            helperInstalled(),
		CustomTitlebar: true, // frameless windows map fine; see window_chrome_linux.go
		// gtk_window_begin_move_drag has no double-click gesture, so the
		// frontend supplies one.
		NativeTitlebarGestures: false,
		SplitTunnel:            helperInstalled(),
		ProcessPicker:          true,
		SystemProxy:            b.available(),
		SystemProxyBackend:     b.name(),
		// Writing ~/.config/autostart/<id>.desktop needs no privileges and every
		// desktop we target reads it.
		Autostart: true,
		// The toggle drives the handler association in mimeapps.list, which is
		// xdg-mime's job. Without xdg-utils there is nothing to drive — the
		// scheme still works if a packaged desktop entry claims it, but the
		// switch would be a lie.
		DeepLinkToggle: deepLinkToggleAvailable(),
		QRScreen:       false,
		OpenFolder:     true,
		// The helper installs an nftables table with the tunnel and removes it
		// with the tunnel — see killswitch_linux.go there. It needs a helper
		// that knows how (protocol 3), and nft to install it with; without
		// either, a switch that changes nothing is worse than no switch.
		KillSwitch: nftAvailable(),
		// Still Windows-only: holding the block past the tunnel means a machine
		// that comes back with no network, and the way out of that has to be as
		// reliable as the block itself. On Windows that is a marker file the app
		// reads at startup; here it would have to survive a helper restart that
		// is deliberately allowed to clean up everything else.
		KillSwitchPersistent: false,
		FirewallRules:        false,
		// The nfqws2 engine runs under the helper, from an nft table that feeds
		// its nfqueue (see dpi_handlers_linux.go there). Measured like the rest:
		// the dpi control and its settings show only when the piece can actually
		// run — the helper is up, nft is here to build the capture table, and the
		// engine binary the package installs beside sing-box is in place. Until
		// the package ships nfqws2 this stays false and the section stays hidden.
		DPIBypass:  helperInstalled() && nftAvailable() && nfqws2Installed(),
		SelfUpdate: installKind(),
	}
}

// deepLinkToggleAvailable reports whether the scheme association can be changed.
func deepLinkToggleAvailable() bool {
	_, err := exec.LookPath("xdg-mime")
	return err == nil
}

// installKind reports how this binary got here, which decides what an update is
// allowed to do to it.
//
//   - "appimage": the runtime sets $APPIMAGE to the bundle's own path, and
//     updating means replacing that one file.
//   - "package": the binary lives in a system prefix, so it is root-owned and
//     belongs to dpkg/rpm. Rewriting it in place would leave the package
//     database describing a file that no longer matches, and would need root
//     the GUI deliberately does not have.
//   - "none": a tarball or a build tree. Writable, but no bare-binary asset is
//     published for Linux to write there, so claiming otherwise would be a
//     promise the manifest cannot keep.
func installKind() string {
	if os.Getenv("APPIMAGE") != "" {
		return "appimage"
	}
	exe, err := os.Executable()
	if err != nil {
		return "none"
	}
	if p, err := filepath.EvalSymlinks(exe); err == nil {
		exe = p
	}
	for _, prefix := range []string{"/usr/bin/", "/usr/local/bin/", "/opt/", "/usr/lib/", "/snap/"} {
		if strings.HasPrefix(exe, prefix) {
			return "package"
		}
	}
	return "none"
}

// tunUnavailableReason distinguishes "this platform has no TUN" from "the
// helper that provides it is not installed" — the second is fixable by the
// user, in one click, and telling them so is the entire point.
func tunUnavailableReason() string { return "no_helper" }

// tunNotReadyReason: the helper is installed, so the remaining question is
// whether we can actually talk to it. Elevation is deliberately not part of the
// answer — the app never becomes root.
func tunNotReadyReason() string {
	if ok, reason := helperReachable(); !ok {
		return reason
	}
	return ""
}

// nftAvailable reports whether the tool the kill-switch is built from is here.
// Ubuntu, Debian and Fedora ship it; a minimal container may not.
func nftAvailable() bool {
	_, err := exec.LookPath("nft")
	return err == nil
}

// nfqws2Installed reports whether the Linux DPI engine is on disk, at the fixed
// path the package installs it to beside sing-box (EnginePath in the helper).
// Stat only — the GUI never runs it; the helper does, as root.
func nfqws2Installed() bool {
	fi, err := os.Stat("/usr/lib/vair/bin/nfqws2")
	return err == nil && !fi.IsDir()
}

// helperServiceCap: Linux's helper is reported through TUNBlockReason.
func helperServiceCap() string { return "" }
