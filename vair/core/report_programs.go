package core

import (
	"path/filepath"
	"strings"
)

// The programs a report looks for. Two VPNs, two DPI bypasses or a traffic
// filter on one machine fight over the same routes, DNS and packets, and the
// user often does not know one is there: a client set to start with Windows,
// a service left by one that was uninstalled. Only these are named — a list of
// everything running would say far more about the person than a diagnosis
// needs.

// reportProgram is one known program: what it is, and the names its processes
// run under — lower case, without ".exe", as on Linux.
type reportProgram struct {
	name, kind string
	exes       []string
}

const (
	kindVPN      = "VPN or proxy client"
	kindDPI      = "DPI bypass"
	kindFilter   = "security or traffic filter"
	kindNetwork  = "virtual network"
	kindDebugger = "traffic inspector"
)

var reportPrograms = []reportProgram{
	{"Happ", kindVPN, []string{"happ", "happd"}},
	{"v2rayN", kindVPN, []string{"v2rayn"}},
	{"NekoRay / NekoBox / Throne", kindVPN, []string{"nekoray", "nekobox", "throne"}},
	{"Hiddify", kindVPN, []string{"hiddify", "hiddifycli", "hiddifyservice"}},
	{"Clash Verge", kindVPN, []string{"clash-verge", "clash verge", "clash-verge-service", "verge-mihomo", "verge-mihomo-alpha"}},
	{"Clash / mihomo", kindVPN, []string{"mihomo", "clash", "clash-meta", "clash for windows", "clash-windows"}},
	{"FlClash", kindVPN, []string{"flclash", "flclashcore", "flclashhelperservice"}},
	{"Karing", kindVPN, []string{"karing", "karingservice"}},
	{"GUI.for.SingBox / GUI.for.Clash", kindVPN, []string{"gui.for.singbox", "gui.for.clash"}},
	{"Invisible Man XRay", kindVPN, []string{"invisible man xray", "invisiblemanxray"}},
	{"Furious", kindVPN, []string{"furious"}},
	{"Netch", kindVPN, []string{"netch"}},
	{"sing-box (another copy)", kindVPN, []string{"sing-box"}},
	{"xray / v2ray (another copy)", kindVPN, []string{"xray", "v2ray", "wv2ray"}},
	{"Outline", kindVPN, []string{"outline", "outlineservice", "outline-client"}},
	{"AmneziaVPN / AmneziaWG", kindVPN, []string{"amneziavpn", "amneziavpn-service", "amneziawg", "awg"}},
	{"WireGuard", kindVPN, []string{"wireguard", "wg-quick"}},
	{"OpenVPN", kindVPN, []string{"openvpn", "openvpn-gui", "openvpnconnect", "openvpnserv", "openvpnserv2", "ovpnagent"}},
	{"Cloudflare WARP", kindVPN, []string{"warp-svc", "cloudflare warp", "warp-taskbar"}},
	{"Proton VPN", kindVPN, []string{"protonvpn", "protonvpnservice", "protonvpn.client", "protonvpn.wireguardservice", "protonvpn-app"}},
	{"NordVPN", kindVPN, []string{"nordvpn", "nordvpn-service", "nordvpnd"}},
	{"ExpressVPN", kindVPN, []string{"expressvpn", "expressvpnd", "expressvpn.systemservice", "expressvpnnotificationservice"}},
	{"Surfshark", kindVPN, []string{"surfshark", "surfshark.service"}},
	{"Windscribe", kindVPN, []string{"windscribe", "windscribeservice"}},
	{"Psiphon", kindVPN, []string{"psiphon3", "psiphon", "psiphon-tunnel-core"}},
	{"Lantern", kindVPN, []string{"lantern"}},
	{"Tor", kindVPN, []string{"tor"}},
	{"Kaspersky VPN", kindVPN, []string{"ksde", "ksdeui"}},
	{"AdGuard VPN", kindVPN, []string{"adguardvpn", "adguardvpnsvc", "adguardvpn.service"}},
	{"Tailscale", kindNetwork, []string{"tailscaled", "tailscale-ipn"}},
	{"ZeroTier", kindNetwork, []string{"zerotier-one", "zerotier-one_x64", "zerotier_desktop_ui"}},
	{"Radmin VPN", kindNetwork, []string{"radminvpn", "rvcontrolsvc"}},
	{"Hamachi", kindNetwork, []string{"hamachi-2", "hamachi-2-ui", "lmiguardiansvc", "hamachid"}},
	{"SoftEther VPN", kindVPN, []string{"vpnclient", "vpnclient_x64", "vpncmgr", "vpncmgr_x64"}},
	{"FortiClient", kindVPN, []string{"forticlient", "fortitray", "fortisslvpndaemon"}},
	{"Cisco Secure Client / AnyConnect", kindVPN, []string{"vpnui", "vpnagent", "csc_ui"}},
	{"GlobalProtect", kindVPN, []string{"pangpa", "pangps"}},
	{"Proxifier", kindVPN, []string{"proxifier"}},
	{"zapret (another copy)", kindDPI, []string{"winws", "winws2", "nfqws", "nfqws2", "tpws", "dvtws"}},
	{"GoodbyeDPI", kindDPI, []string{"goodbyedpi"}},
	{"ByeDPI", kindDPI, []string{"byedpi", "ciadpi"}},
	{"SpoofDPI", kindDPI, []string{"spoofdpi"}},
	{"PowerTunnel / GreenTunnel", kindDPI, []string{"powertunnel", "green-tunnel", "greentunnel"}},
	{"AdGuard", kindFilter, []string{"adguard", "adguardsvc", "adguardhome"}},
	{"Kaspersky", kindFilter, []string{"avp", "avpui"}},
	{"ESET", kindFilter, []string{"ekrn", "egui"}},
	{"Dr.Web", kindFilter, []string{"dwservice", "spideragent", "dwnetfilter", "frwl_svc"}},
	{"Avast / AVG", kindFilter, []string{"avastsvc", "avastui", "avgsvc", "avgui"}},
	{"Bitdefender", kindFilter, []string{"bdagent", "vsserv", "bdservicehost"}},
	{"Norton", kindFilter, []string{"nortonsecurity", "nsservice"}},
	{"McAfee", kindFilter, []string{"mcshield", "mfefire", "mfemms"}},
	{"360 Total Security", kindFilter, []string{"360tray", "qhsafetray", "360sd"}},
	{"Comodo", kindFilter, []string{"cmdagent", "cis"}},
	{"GlassWire", kindFilter, []string{"glasswire", "gwctlsrv"}},
	{"NetLimiter", kindFilter, []string{"nlclientapp", "nlsvc"}},
	{"simplewall", kindFilter, []string{"simplewall"}},
	{"Windows Firewall Control", kindFilter, []string{"wfc", "wfcs"}},
	{"Portmaster", kindFilter, []string{"portmaster-core", "portmaster-start", "portmaster"}},
	{"cFosSpeed / ASUS GameFirst", kindFilter, []string{"cfosspeed", "gamefirst"}},
	{"Killer Networking", kindFilter, []string{"killernetworkservice", "killercontrolcenter"}},
	{"OpenSnitch", kindFilter, []string{"opensnitchd", "opensnitch-ui"}},
	{"Wireshark", kindDebugger, []string{"wireshark", "dumpcap"}},
	{"Fiddler", kindDebugger, []string{"fiddler", "fiddler everywhere"}},
	{"Charles", kindDebugger, []string{"charles"}},
	{"mitmproxy", kindDebugger, []string{"mitmproxy", "mitmdump", "mitmweb"}},
	{"VirtualBox", kindNetwork, []string{"virtualbox", "vboxsvc", "virtualboxvm"}},
	{"VMware", kindNetwork, []string{"vmware", "vmnat", "vmnetdhcp", "vmware-authd"}},
	{"Docker Desktop", kindNetwork, []string{"docker desktop", "com.docker.backend"}},
}

// reportProgramByExe maps a process name (lower case, no ".exe") to its entry.
var reportProgramByExe = func() map[string]*reportProgram {
	m := map[string]*reportProgram{}
	for i := range reportPrograms {
		for _, e := range reportPrograms[i].exes {
			m[e] = &reportPrograms[i]
		}
	}
	return m
}()

// reportProcName is a process's name as the table writes it.
func reportProcName(exe string) string {
	n := strings.ToLower(filepath.Base(exe))
	return strings.TrimSuffix(n, ".exe")
}

// reportOwnProcess reports whether path is one of Vair's own programs — the
// engines it runs, from the folders it runs them from — which carry the same
// names as some of the programs above.
func reportOwnProcess(path string, ownDirs []string) bool {
	if path == "" {
		return false
	}
	d := strings.ToLower(filepath.Clean(filepath.Dir(path)))
	for _, o := range ownDirs {
		if d == strings.ToLower(filepath.Clean(o)) {
			return true
		}
	}
	return false
}

// reportOwnDirs are the folders Vair's own programs run from.
func reportOwnDirs() []string {
	var out []string
	xray, singbox := engineBins()
	for _, p := range []string{xray, singbox} {
		if p != "" {
			out = append(out, filepath.Dir(p))
		}
	}
	out = append(out, reportExtraEngineDirs()...)
	return out
}

// reportEngineNames are the names Vair's own engines run under. A process of
// that name whose file cannot be read — run by another user, as the service
// runs Vair's — may be Vair's own; the report says so rather than guess.
var reportEngineNames = map[string]bool{"sing-box": true, "xray": true, "winws2": true, "nfqws2": true}

// reportWhere is the "where" column for a matched process.
func reportWhere(path, exe string) string {
	if path != "" {
		return path
	}
	if reportEngineNames[reportProcName(exe)] {
		return exe + " (file not readable: run by another user — Vair's own engine runs as the service, so it may be this)"
	}
	return exe + " (file not readable)"
}
