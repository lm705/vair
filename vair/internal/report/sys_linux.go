package report

import (
	"bufio"
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"vair/internal/osutil"

	"vair/internal/sysproxy"

	"vair/internal/leakcheck"
)

// network.txt and system.txt on Linux: the same questions as on Windows,
// asked of /proc, /etc and the usual tools — the routes and the policy rules,
// the resolvers, the desktop's proxy, the kernel's switches that decide
// whether the window and the tunnel can start at all, and the other network
// programs running.

// reportNetwork is network.txt.
func reportNetwork(now Snapshot) string {
	var b strings.Builder
	b.WriteString("Adapters\n")
	b.WriteString(indent(reportInterfaces(), "  "))
	b.WriteString("\nRoutes to the internet (default routes and the halves VPNs add)\n")
	b.WriteString(reportLinuxDefaultRoutes())
	b.WriteString("\nPolicy rules, IPv4\n")
	b.WriteString(indent(reportCmd("ip", "rule", "show"), "  "))
	b.WriteString("\nPolicy rules, IPv6\n")
	b.WriteString(indent(reportCmd("ip", "-6", "rule", "show"), "  "))
	b.WriteString("\nDNS servers by adapter\n")
	res := leakcheck.LinkResolvers()
	var links []string
	for l := range res {
		links = append(links, l)
	}
	sort.Strings(links)
	if len(links) == 0 {
		b.WriteString("  none found\n")
	}
	for _, l := range links {
		fmt.Fprintf(&b, "  %-16s %s\n", l, joinAddrs(res[l]))
	}
	b.WriteString("\n/etc/resolv.conf\n")
	b.WriteString(reportResolvConf())
	b.WriteString("\nDesktop proxy\n")
	b.WriteString(reportLinuxProxy())
	b.WriteString("\nhosts file\n")
	if data, err := os.ReadFile("/etc/hosts"); err == nil {
		b.WriteString(reportHostsLines(string(data), now.CheckURL))
	} else {
		fmt.Fprintf(&b, "  (could not be read: %v)\n", err)
	}
	b.WriteString(reportBrowserDNS())
	return b.String()
}

// reportEvents: no event log is read on Linux.
func reportEvents() string { return "" }

// reportSystem is system.txt.
func reportSystem(now Snapshot) string {
	var b strings.Builder
	line := func(k, v string) {
		if v == "" {
			v = "—"
		}
		fmt.Fprintf(&b, "  %-34s %s\n", k, v)
	}
	b.WriteString("Kernel and desktop\n")
	line("kernel", readTrim("/proc/sys/kernel/osrelease"))
	line("desktop", os.Getenv("XDG_CURRENT_DESKTOP"))
	line("session", os.Getenv("XDG_SESSION_TYPE"))
	b.WriteString("\nSwitches\n")
	line("IPv6 turned off (all)", readTrim("/proc/sys/net/ipv6/conf/all/disable_ipv6"))
	line("turned off for Vair", yesNo(osutil.SystemIPv6Off()))
	line("user namespaces limited (AppArmor)", readTrim("/proc/sys/kernel/apparmor_restrict_unprivileged_userns"))
	line("unprivileged user namespaces", readTrim("/proc/sys/kernel/unprivileged_userns_clone"))
	line("IPv4 forwarding", readTrim("/proc/sys/net/ipv4/ip_forward"))
	line("reverse-path filter (all)", readTrim("/proc/sys/net/ipv4/conf/all/rp_filter"))
	b.WriteString("\nOther network programs running now\n")
	b.WriteString(reportLinuxPrograms(now.Engines))
	return b.String()
}

// reportExtraEngineDirs: where the packages put the engines the helper runs.
func reportExtraEngineDirs() []string { return []string{"/usr/lib/vair/bin"} }

func readTrim(path string) string {
	data, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(data))
}

func indent(s, pre string) string {
	if s == "" {
		return ""
	}
	lines := strings.Split(strings.TrimRight(s, "\n"), "\n")
	for i, l := range lines {
		lines[i] = pre + l
	}
	return strings.Join(lines, "\n") + "\n"
}

// reportCmd runs a read-only tool for its output, briefly.
func reportCmd(name string, args ...string) string {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, name, args...).CombinedOutput()
	if err != nil && len(out) == 0 {
		return "(" + name + ": " + err.Error() + ")\n"
	}
	return string(out)
}

// reportLinuxDefaultRoutes reads the kernel's route tables for the default
// routes and the /1 halves, every table — a VPN's routes often live in a table
// of their own, reached by a policy rule.
func reportLinuxDefaultRoutes() string {
	var b strings.Builder
	n := 0
	for _, fam := range []string{"-4", "-6"} {
		out := reportCmd("ip", fam, "route", "show", "table", "all")
		for _, l := range strings.Split(out, "\n") {
			f := strings.Fields(l)
			if len(f) == 0 {
				continue
			}
			d := f[0]
			if d == "unreachable" || d == "blackhole" || d == "prohibit" || d == "throw" {
				if len(f) < 2 {
					continue
				}
				d = f[1]
			}
			if d == "default" || d == "0.0.0.0/1" || d == "128.0.0.0/1" || d == "::/1" || d == "8000::/1" {
				b.WriteString("  " + l + "\n")
				n++
			}
		}
	}
	if n == 0 {
		b.WriteString("  none\n")
	}
	return b.String()
}

// reportResolvConf says what /etc/resolv.conf is — systemd-resolved's stub, a
// link to its full file, or a file of its own — and its nameserver lines.
func reportResolvConf() string {
	var b strings.Builder
	if t, err := os.Readlink("/etc/resolv.conf"); err == nil {
		fmt.Fprintf(&b, "  link to %s\n", t)
	}
	f, err := os.Open("/etc/resolv.conf")
	if err != nil {
		fmt.Fprintf(&b, "  (could not be read: %v)\n", err)
		return b.String()
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		l := strings.TrimSpace(sc.Text())
		if strings.HasPrefix(l, "nameserver") || strings.HasPrefix(l, "options") {
			b.WriteString("  " + l + "\n")
		}
	}
	return b.String()
}

// reportLinuxProxy: the desktop's proxy setting and the proxy variables this
// copy was started with.
func reportLinuxProxy() string {
	var b strings.Builder
	if mode, err := sysproxy.GSetting("org.gnome.system.proxy", "mode"); err == nil {
		fmt.Fprintf(&b, "  %-16s %s\n", "GNOME mode", strings.Trim(mode, "'"))
		for _, k := range []string{"http", "https", "socks"} {
			h, _ := sysproxy.GSetting("org.gnome.system.proxy."+k, "host")
			p, _ := sysproxy.GSetting("org.gnome.system.proxy."+k, "port")
			if h = strings.Trim(h, "'"); h != "" {
				fmt.Fprintf(&b, "  %-16s %s:%s\n", "GNOME "+k, h, p)
			}
		}
	}
	for _, v := range []string{"http_proxy", "https_proxy", "all_proxy", "no_proxy", "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY"} {
		if s := os.Getenv(v); s != "" {
			fmt.Fprintf(&b, "  %-16s %s\n", v, s)
		}
	}
	if b.Len() == 0 {
		b.WriteString("  none\n")
	}
	return b.String()
}

// reportLinuxPrograms names the known network programs among the running
// processes (reportPrograms), by /proc's comm and, where it can be read, exe.
func reportLinuxPrograms(bins []string) string {
	ents, err := os.ReadDir("/proc")
	if err != nil {
		return "  (the process list could not be read: " + err.Error() + ")\n"
	}
	own := reportOwnDirs(bins)
	seen := map[string]bool{}
	var lines []string
	for _, e := range ents {
		pid := e.Name()
		if pid == "" || pid[0] < '0' || pid[0] > '9' {
			continue
		}
		path, _ := os.Readlink(filepath.Join("/proc", pid, "exe"))
		name := readTrim(filepath.Join("/proc", pid, "comm"))
		p := reportProgramByExe[reportProcName(name)]
		if p == nil && path != "" {
			p = reportProgramByExe[reportProcName(path)]
		}
		if p == nil || reportOwnProcess(path, own) {
			continue
		}
		where := reportWhere(path, name)
		if seen[where] {
			continue
		}
		seen[where] = true
		lines = append(lines, fmt.Sprintf("  %-34s %-28s %s", p.name, p.kind, where))
	}
	sort.Strings(lines)
	if len(lines) == 0 {
		return "  none of the known ones\n"
	}
	return strings.Join(lines, "\n") + "\n"
}
