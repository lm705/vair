//go:build windows || linux

package core

import (
	"fmt"
	"runtime"
	"strings"
	"time"

	"vair/helper/api"
)

// reportService asks the Vair service for what only it can see: the end of
// its own log and the filtering other programs have set up. It never starts a
// stopped service — a report describes the machine as it is — and says why
// when there is nothing to ask.
func reportService() (*api.Diagnostics, string) {
	if why := reportServiceAbsent(); why != "" {
		return nil, why
	}
	h, err := dialHelper()
	if err != nil {
		return nil, "not reachable: " + err.Error()
	}
	defer h.Close()
	resp, err := h.call(&api.Request{Op: api.OpDiagnostics}, 20*time.Second)
	if err != nil {
		return nil, err.Error()
	}
	if resp.Diagnostics == nil {
		return nil, "the service sent nothing"
	}
	return resp.Diagnostics, ""
}

// reportHelperLog is helper.log: the end of the service's log as it sent it.
func reportHelperLog(d *api.Diagnostics, why string) string {
	var b strings.Builder
	switch {
	case d == nil:
		fmt.Fprintf(&b, "# The Vair service's log is not here: %s\n", why)
		return b.String()
	case d.LogError != "":
		fmt.Fprintf(&b, "# The service could not read its log: %s\n", d.LogError)
	}
	b.WriteString("# The end of the Vair service's own log.")
	if d.LogLeftOut > 0 {
		fmt.Fprintf(&b, " %d lines about other accounts on this computer are left out.", d.LogLeftOut)
	}
	b.WriteString("\n")
	for _, ln := range d.Log {
		b.WriteString(ln + "\n")
	}
	return b.String()
}

// reportFiltering is the filtering section of system.txt.
func reportFiltering(d *api.Diagnostics, why string, local *api.WFPInventory, localErr string) string {
	var b strings.Builder
	inv := local
	src := "read by this copy of Vair"
	if d != nil {
		inv, src = d.WFP, "read by the Vair service"
	}
	if d != nil && len(d.Nftables) > 0 {
		b.WriteString("\n── nftables: tables and chains (read by the Vair helper) ──\n")
		for _, ln := range d.Nftables {
			b.WriteString("  " + ln + "\n")
		}
		return b.String()
	}
	switch {
	case inv != nil:
		b.WriteString("\n── Windows Filtering Platform (" + src + ") ──\n")
		b.WriteString(reportWFP(inv))
	case d != nil && d.FilterError != "":
		b.WriteString("\n── Filtering ──\n  not readable: " + d.FilterError + "\n")
	case d != nil && runtime.GOOS == "linux":
		// Said, not left out: no section read as "not looked at".
		b.WriteString("\n── nftables: tables and chains (read by the Vair helper) ──\n  no tables\n")
	case d == nil && localErr != "":
		b.WriteString("\n── Filtering ──\n  not read: the service " + why + "; without it: " + localErr + "\n")
	}
	return b.String()
}

// reportWFP lays the inventory out: the sublayers first, since between them a
// block wins and their order decides who is asked first.
func reportWFP(inv *api.WFPInventory) string {
	var b strings.Builder
	b.WriteString("Sublayers with filters (a block in any of them wins over a permit in another):\n")
	fmt.Fprintf(&b, "  %-6s %7s %9s %8s %8s %7s  %s\n", "weight", "filters", "block out", "block in", "redirect", "callout", "sublayer — provider")
	for _, s := range inv.Sublayers {
		name := s.Name
		if s.Provider != "" {
			name += " — " + s.Provider
		}
		fmt.Fprintf(&b, "  %#04x %7d %9s %8s %8s %7s  %s\n", s.Weight, s.Filters, zeroDash(s.BlocksOut), zeroDash(s.BlocksIn), zeroDash(s.Redirects), zeroDash(s.Callouts), name)
	}
	b.WriteString("Providers (programs registered with the platform; Windows' own only with filters):\n")
	for _, p := range inv.Providers {
		if p.Filters == 0 && reportWindowsProvider(p.Name, p.Service) {
			continue
		}
		line := "  " + p.Name
		if p.Service != "" {
			svc := "service " + p.Service
			if what := reportWindowsServices[strings.ToLower(p.Service)]; what != "" {
				svc += " — " + what
			}
			line += " (" + svc + ")"
		}
		line += fmt.Sprintf(": filters %d", p.Filters)
		if p.Persistent {
			line += ", kept across restarts"
		}
		b.WriteString(line + "\n")
	}
	b.WriteString("Callouts (drivers that inspect traffic), by provider:\n")
	for _, c := range inv.Callouts {
		who := c.Provider
		if who == "" {
			who = "(no provider)"
		}
		line := fmt.Sprintf("  %s: %d", who, c.Count)
		if c.Provider != "" && !reportWindowsProvider(c.Provider, "") && len(c.Names) > 0 {
			line += " — " + strings.Join(c.Names, "; ")
			if c.Count > len(c.Names) {
				line += "; …"
			}
		}
		b.WriteString(line + "\n")
	}
	return b.String()
}

func zeroDash(n int) string {
	if n == 0 {
		return "-"
	}
	return fmt.Sprint(n)
}

// reportWindowsServices are Windows' own services that register providers.
var reportWindowsServices = map[string]string{
	"mpssvc": "Windows Firewall", "ikeext": "IPsec", "policyagent": "IPsec policy", "ndu": "network data usage",
	"bfe": "Base Filtering Engine", "windefend": "Microsoft Defender", "wcmsvc": "connection manager",
}

// reportWindowsProvider: one of Windows' own providers, the same on every
// machine. Their names come in the system's language, so the vendor is looked
// for in the languages Vair's users write in as well.
func reportWindowsProvider(name, service string) bool {
	if reportWindowsServices[strings.ToLower(service)] != "" {
		return true
	}
	l := strings.ToLower(name)
	for _, w := range []string{"microsoft", "майкрософт", "windows", "@bfe.dll", "wfp"} {
		if strings.Contains(l, w) {
			return true
		}
	}
	return false
}
