package core

import (
	"sync/atomic"

	"vair/internal/enginecfg"
)

// A computer that shares its connection — Mobile Hotspot, Internet Connection
// Sharing, forwarding turned on by hand. Windows then sends every connection by
// the routing table alone, whatever network card its socket was tied to, and
// the table leads into the tunnel: sing-box's own connections, the one to the
// VPN server included, come back to it. So a tunnel is built for that
// (enginecfg.Session.KeepInTunnel), and one that is up when the sharing starts
// is made again. uplinkForwards tells the two apart; it is per platform.

// sharedNote is the note under the routing mode of such a session.
const sharedNote = "This computer shares its connection with other devices, so everything goes through the VPN: Windows returns what is sent around the tunnel back into it."

// sharingSaid: the user has been told, since the sharing began.
var sharingSaid atomic.Bool

// tunFacts is what a tunnel built from s started with. The user is told when
// its routes are not the ones in the settings.
func tunFacts(s *enginecfg.Session, engine string) *sessionFacts {
	f := captureSessionFacts(engine)
	if !s.Shared {
		sharingSaid.Store(false)
		return f
	}
	vlog("warning", "this computer shares its connection with other devices: Windows lets nothing around the tunnel, so everything goes through the VPN")
	if !f.AllTunnelled && !sharingSaid.Swap(true) {
		desktopNotify("Vair", notifySharing())
	}
	f.Shared, f.AllTunnelled = true, true
	f.RoutingMode, f.LeakProtect = s.Mode, s.LeakProtection
	f.RuleCounts[0], f.DirectApps, f.DPISites = 0, 0, 0
	return f
}

func notifySharing() string {
	settingsMu.RLock()
	lang := appSettings.Language
	settingsMu.RUnlock()
	if lang == "ru" {
		return "Компьютер раздаёт интернет другим устройствам. Пока раздача включена, через VPN идёт весь трафик, в том числе сайты и приложения «без VPN»."
	}
	return "This computer shares its connection with other devices. While it does, all traffic goes through the VPN, the sites and apps “without VPN” included."
}
