package report

import (
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"

	"vair/internal/sysproxy"
)

// network.txt on Windows: where the system sends traffic, and who decides.
//
// A tunnel that comes up and carries nothing is, more often than not, a
// question this file answers: another adapter that holds the default route
// with a better metric, a DNS server only one adapter can reach, a system
// proxy someone else left switched on, a DNS policy rule that sends names to a
// corporate server. Read straight from the system — no PowerShell, which a
// report made while an antivirus is watching should not need.

// reportNetwork is network.txt.
func reportNetwork(now Snapshot) string {
	var b strings.Builder
	ads, err := reportAdapters()
	if err != nil {
		fmt.Fprintf(&b, "Adapters: %v\n\n%s", err, reportInterfaces())
	} else {
		b.WriteString(reportAdapterText(ads))
	}
	b.WriteString("\n")
	b.WriteString(reportTunnelAdaptersText())
	b.WriteString("\n")
	b.WriteString(reportRoutes(ads))
	b.WriteString("\n")
	b.WriteString(reportSystemProxy(now.Connection))
	b.WriteString("\n")
	b.WriteString(reportNRPT())
	b.WriteString("\n")
	b.WriteString(reportHostsFile(now.CheckURL))
	b.WriteString(reportWindowsDNS())
	b.WriteString(reportBrowserDNS())
	return b.String()
}

// reportAdapter is one adapter as the report shows it.
type reportAdapter struct {
	luid        uint64
	index       uint32
	name, desc  string
	ifType      uint32
	status      uint32
	mtu         uint32
	metric4     uint32
	metric6     uint32
	v4, v6, ll6 int
	gateways    []netip.Addr
	dns         []netip.Addr
}

// reportAdapters reads every adapter but loopback.
func reportAdapters() ([]reportAdapter, error) {
	size := uint32(32 * 1024)
	var buf []byte
	for attempt := 0; ; attempt++ {
		buf = make([]byte, size)
		err := windows.GetAdaptersAddresses(windows.AF_UNSPEC,
			windows.GAA_FLAG_INCLUDE_GATEWAYS|windows.GAA_FLAG_SKIP_MULTICAST|windows.GAA_FLAG_SKIP_ANYCAST,
			0, (*windows.IpAdapterAddresses)(unsafe.Pointer(&buf[0])), &size)
		if err == windows.ERROR_BUFFER_OVERFLOW && attempt < 3 {
			continue
		}
		if err != nil {
			return nil, err
		}
		break
	}
	var out []reportAdapter
	for a := (*windows.IpAdapterAddresses)(unsafe.Pointer(&buf[0])); a != nil; a = a.Next {
		if a.IfType == windows.IF_TYPE_SOFTWARE_LOOPBACK {
			continue
		}
		r := reportAdapter{
			luid:    a.Luid,
			index:   a.IfIndex,
			name:    windows.UTF16PtrToString(a.FriendlyName),
			desc:    windows.UTF16PtrToString(a.Description),
			ifType:  a.IfType,
			status:  a.OperStatus,
			mtu:     a.Mtu,
			metric4: a.Ipv4Metric,
			metric6: a.Ipv6Metric,
		}
		if r.index == 0 {
			r.index = a.Ipv6IfIndex
		}
		for u := a.FirstUnicastAddress; u != nil; u = u.Next {
			ip, ok := netip.AddrFromSlice(u.Address.IP())
			if !ok {
				continue
			}
			ip = ip.Unmap()
			switch {
			case ip.Is4():
				r.v4++
			case ip.IsLinkLocalUnicast():
				r.ll6++
			default:
				r.v6++
			}
		}
		for g := a.FirstGatewayAddress; g != nil; g = g.Next {
			if ip, ok := netip.AddrFromSlice(g.Address.IP()); ok {
				r.gateways = append(r.gateways, ip.Unmap())
			}
		}
		for d := a.FirstDnsServerAddress; d != nil; d = d.Next {
			if ip, ok := netip.AddrFromSlice(d.Address.IP()); ok && !siteLocalDNSPlaceholder(ip) {
				r.dns = append(r.dns, ip.Unmap())
			}
		}
		out = append(out, r)
	}
	return out, nil
}

// siteLocalDNSPlaceholder is fec0:0:0:ffff::1–3: what Windows lists as the
// IPv6 DNS servers of an adapter that was given none. Noise in a report.
func siteLocalDNSPlaceholder(ip netip.Addr) bool {
	if !ip.Is6() || ip.Is4In6() {
		return false
	}
	b := ip.As16()
	head := [14]byte{0xfe, 0xc0, 0, 0, 0, 0, 0xff, 0xff}
	return [14]byte(b[:14]) == head && b[14] == 0 && b[15] >= 1 && b[15] <= 3
}

func reportAdapterText(ads []reportAdapter) string {
	var b strings.Builder
	b.WriteString("Adapters\n")
	for _, a := range ads {
		fmt.Fprintf(&b, "  %s\n", a.name)
		fmt.Fprintf(&b, "    %-14s %s\n", "description", a.desc)
		fmt.Fprintf(&b, "    %-14s %s, %s, index %d\n", "kind", reportIfType(a.ifType), reportOperStatus(a.status), a.index)
		fmt.Fprintf(&b, "    %-14s MTU %d, metric IPv4 %d, IPv6 %d\n", "link", a.mtu, a.metric4, a.metric6)
		fmt.Fprintf(&b, "    %-14s IPv4 %d, IPv6 %d (+%d link-local)\n", "addresses", a.v4, a.v6, a.ll6)
		if len(a.gateways) > 0 {
			fmt.Fprintf(&b, "    %-14s %s\n", "gateway", joinAddrs(a.gateways))
		}
		if len(a.dns) > 0 {
			fmt.Fprintf(&b, "    %-14s %s\n", "DNS servers", joinAddrs(a.dns))
		}
	}
	return b.String()
}

func reportIfType(t uint32) string {
	switch t {
	case windows.IF_TYPE_ETHERNET_CSMACD:
		return "ethernet"
	case windows.IF_TYPE_IEEE80211:
		return "wi-fi"
	case windows.IF_TYPE_PPP:
		return "ppp"
	case windows.IF_TYPE_TUNNEL:
		return "tunnel"
	case 53: // IF_TYPE_PROP_VIRTUAL: Wintun, TAP and most VPN adapters
		return "virtual"
	case 243, 244: // IF_TYPE_WWANPP, IF_TYPE_WWANPP2
		return "mobile broadband"
	}
	return fmt.Sprintf("type %d", t)
}

func reportOperStatus(s uint32) string {
	switch s {
	case 1:
		return "up"
	case 2:
		return "down"
	case 3:
		return "testing"
	case 5:
		return "dormant"
	case 6:
		return "not present"
	case 7:
		return "lower layer down"
	}
	return "status unknown"
}

// reportRoutes lists the routes that decide where the internet goes — the
// default ones and the halves (0.0.0.0/1, 128.0.0.0/1 and their IPv6 twins)
// VPNs use to win over them — and names the adapter Windows picks for an
// internet address right now.
func reportRoutes(ads []reportAdapter) string {
	names := map[uint64]reportAdapter{}
	for _, a := range ads {
		names[a.luid] = a
	}
	var b strings.Builder
	b.WriteString("Routes to the internet (default routes and the halves VPNs add)\n")
	var tab *windows.MibIpForwardTable2
	if err := windows.GetIpForwardTable2(windows.AF_UNSPEC, &tab); err != nil {
		fmt.Fprintf(&b, "  (the routing table could not be read: %v)\n", err)
	} else {
		type row struct {
			prefix, via, on string
			metric          uint32
		}
		var rows []row
		for _, r := range tab.Rows() {
			if r.DestinationPrefix.PrefixLength > 1 {
				continue
			}
			dst := rawSockaddrAddr(&r.DestinationPrefix.Prefix)
			if !dst.IsValid() {
				continue
			}
			via := "on-link"
			if nh := rawSockaddrAddr(&r.NextHop); nh.IsValid() && !nh.IsUnspecified() {
				via = "via " + nh.String()
			}
			a, ok := names[r.InterfaceLuid]
			on := fmt.Sprintf("interface %d", r.InterfaceIndex)
			metric := r.Metric
			if ok {
				on = a.name
				if dst.Is4() {
					metric += a.metric4
				} else {
					metric += a.metric6
				}
			}
			rows = append(rows, row{
				prefix: netip.PrefixFrom(dst, int(r.DestinationPrefix.PrefixLength)).String(),
				via:    via, on: on, metric: metric,
			})
		}
		windows.FreeMibTable(unsafe.Pointer(tab))
		sort.SliceStable(rows, func(i, j int) bool {
			if rows[i].prefix != rows[j].prefix {
				return rows[i].prefix < rows[j].prefix
			}
			return rows[i].metric < rows[j].metric
		})
		if len(rows) == 0 {
			b.WriteString("  (none: this system has no way to the internet)\n")
		}
		for _, r := range rows {
			fmt.Fprintf(&b, "  %-16s %-26s %-32s metric %d\n", r.prefix, r.via, r.on, r.metric)
		}
	}
	b.WriteString("\nWhere Windows sends an internet address now\n")
	fmt.Fprintf(&b, "  IPv4: %s\n", reportBestInterface(&windows.SockaddrInet4{Addr: [4]byte{203, 0, 113, 1}}))
	fmt.Fprintf(&b, "  IPv6: %s\n", reportBestInterface(&windows.SockaddrInet6{Addr: [16]byte{0x20, 0x01, 0x0d, 0xb8, 15: 1}}))
	return b.String()
}

// reportBestInterface names the adapter Windows would send sa's traffic
// through. The addresses asked about are documentation ones: nothing is sent.
func reportBestInterface(sa windows.Sockaddr) string {
	var idx uint32
	if err := windows.GetBestInterfaceEx(sa, &idx); err != nil {
		return "no route"
	}
	if it, err := net.InterfaceByIndex(int(idx)); err == nil {
		return fmt.Sprintf("%s (index %d)", it.Name, idx)
	}
	return fmt.Sprintf("interface %d", idx)
}

// rawSockaddrAddr reads the address out of a SOCKADDR_INET.
func rawSockaddrAddr(sa *windows.RawSockaddrInet) netip.Addr {
	switch sa.Family {
	case windows.AF_INET:
		v4 := (*windows.RawSockaddrInet4)(unsafe.Pointer(sa))
		return netip.AddrFrom4(v4.Addr)
	case windows.AF_INET6:
		v6 := (*windows.RawSockaddrInet6)(unsafe.Pointer(sa))
		return netip.AddrFrom16(v6.Addr)
	}
	return netip.Addr{}
}

// reportSystemProxy is the proxy Windows hands to the programs that ask it
// (WinINET, the user's) — switched on by Vair in proxy mode, and left behind by
// other clients often enough to matter.
func reportSystemProxy(c Connection) string {
	var b strings.Builder
	b.WriteString("System proxy (this user's)\n")
	k, err := registry.OpenKey(registry.CURRENT_USER, `Software\Microsoft\Windows\CurrentVersion\Internet Settings`, registry.QUERY_VALUE)
	if err != nil {
		fmt.Fprintf(&b, "  (could not be read: %v)\n", err)
		return b.String()
	}
	defer k.Close()
	on, _, _ := k.GetIntegerValue("ProxyEnable")
	server, _, _ := k.GetStringValue("ProxyServer")
	pac, _, _ := k.GetStringValue("AutoConfigURL")
	line := func(on bool, server, pac string) {
		fmt.Fprintf(&b, "  %-14s %s\n", "switched on", yesNo(on))
		if server != "" {
			owner := ""
			if c.SystemProxy && c.HTTPPort > 0 && strings.HasSuffix(server, fmt.Sprintf(":%d", c.HTTPPort)) {
				owner = " (Vair's, this session)"
			}
			fmt.Fprintf(&b, "  %-14s %s%s\n", "server", server, owner)
		}
		if pac != "" {
			fmt.Fprintf(&b, "  %-14s %s\n", "PAC script", pac)
		}
	}
	line(on != 0, server, pac)
	for _, conn := range sysproxy.ActiveConnections() {
		b.WriteString("  A dial-up, PPPoE or VPN connection of Windows is up; programs go by its setting:\n")
		line(conn.On, conn.Server, conn.PAC)
	}
	return b.String()
}

// reportNRPT lists the DNS policy rules (NRPT): names that Windows sends to a
// DNS server of the rule's choosing, whatever the adapters say. Corporate VPNs
// and some filters set them; a tunnel's DNS does not see those names.
func reportNRPT() string {
	var b strings.Builder
	b.WriteString("DNS policy rules (NRPT)\n")
	n := 0
	for _, where := range []struct{ label, path string }{
		{"group policy", `SOFTWARE\Policies\Microsoft\Windows NT\DNSClient\DnsPolicyConfig`},
		{"local", `SYSTEM\CurrentControlSet\Services\Dnscache\Parameters\DnsPolicyConfig`},
	} {
		k, err := registry.OpenKey(registry.LOCAL_MACHINE, where.path, registry.ENUMERATE_SUB_KEYS)
		if err != nil {
			continue
		}
		subs, _ := k.ReadSubKeyNames(-1)
		k.Close()
		for _, s := range subs {
			rk, err := registry.OpenKey(registry.LOCAL_MACHINE, where.path+`\`+s, registry.QUERY_VALUE)
			if err != nil {
				continue
			}
			names, _, _ := rk.GetStringsValue("Name")
			servers, _, _ := rk.GetStringValue("GenericDNSServers")
			rk.Close()
			n++
			if servers == "" {
				servers = "—"
			}
			// A rule can name dozens of reverse zones; the first few say whose
			// it is.
			shown := names
			more := ""
			if len(names) > 4 {
				shown = names[:4]
				more = fmt.Sprintf(" … and %d more", len(names)-4)
			}
			fmt.Fprintf(&b, "  %-12s %s%s → %s\n", where.label, strings.Join(shown, " "), more, servers)
		}
	}
	if n == 0 {
		b.WriteString("  none\n")
	}
	return b.String()
}

// reportHostsFile says how many entries the hosts file has, and shows only
// those that name one of the hosts Vair itself uses — a line there can break
// its checks or updates. The other entries are the user's business.
func reportHostsFile(checkURL string) string {
	var b strings.Builder
	b.WriteString("hosts file\n")
	dir := os.Getenv("SystemRoot")
	if dir == "" {
		dir = `C:\Windows`
	}
	data, err := os.ReadFile(filepath.Join(dir, `System32\drivers\etc\hosts`))
	if err != nil {
		fmt.Fprintf(&b, "  (could not be read: %v)\n", err)
		return b.String()
	}
	b.WriteString(reportHostsLines(string(data), checkURL))
	return b.String()
}
