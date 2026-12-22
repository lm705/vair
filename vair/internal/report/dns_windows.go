package report

import (
	"fmt"
	"strings"

	"golang.org/x/sys/windows/registry"
)

// Windows' own DNS settings that decide where a lookup goes besides the
// adapters' servers: the policy that has the DNS client ask every adapter at
// once (with it, a lookup can leave by the physical adapter beside the
// tunnel), and encrypted DNS — Windows 11's per-adapter DNS over HTTPS, which
// sends lookups to its server over 443 instead of to the adapter's.

func reportWindowsDNS() string {
	var b strings.Builder
	b.WriteString("\n── Windows' DNS settings ──\n")
	dword := func(path, name string) (uint64, bool) {
		k, err := registry.OpenKey(registry.LOCAL_MACHINE, path, registry.QUERY_VALUE)
		if err != nil {
			return 0, false
		}
		defer k.Close()
		v, _, err := k.GetIntegerValue(name)
		return v, err == nil
	}
	const pol = `SOFTWARE\Policies\Microsoft\Windows NT\DNSClient`
	const par = `SYSTEM\CurrentControlSet\Services\Dnscache\Parameters`

	smart := "on (Windows' default: a lookup goes to every adapter's servers at once)"
	if v, ok := dword(pol, "DisableSmartNameResolution"); ok && v == 1 {
		smart = "off by policy (one adapter at a time, in order)"
	} else if v, ok := dword(par, "DisableSmartNameResolution"); ok && v == 1 {
		smart = "off (one adapter at a time, in order)"
	}
	fmt.Fprintf(&b, "  Smart multi-homed name resolution: %s\n", smart)
	if v, ok := dword(par, "DisableParallelAandAAAA"); ok {
		fmt.Fprintf(&b, "  DisableParallelAandAAAA: %d\n", v)
	}
	if v, ok := dword(pol, "EnableMulticast"); ok {
		fmt.Fprintf(&b, "  LLMNR by policy: %s\n", map[bool]string{true: "on", false: "off"}[v != 0])
	}
	if v, ok := dword(pol, "DoHPolicy"); ok {
		fmt.Fprintf(&b, "  DNS over HTTPS by policy: %s\n", map[uint64]string{1: "prohibited", 2: "allowed", 3: "required"}[v])
	}
	if v, ok := dword(par, "EnableAutoDoh"); ok {
		fmt.Fprintf(&b, "  EnableAutoDoh: %d\n", v)
	}

	// Per adapter: Settings → network → DNS server assignment → encryption.
	root := `SYSTEM\CurrentControlSet\Services\Dnscache\InterfaceSpecificParameters`
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, root, registry.ENUMERATE_SUB_KEYS)
	n := 0
	if err == nil {
		ifs, _ := k.ReadSubKeyNames(-1)
		k.Close()
		for _, guid := range ifs {
			for _, fam := range []string{"Doh", "Doh6"} {
				dk, err := registry.OpenKey(registry.LOCAL_MACHINE, root+`\`+guid+`\DohInterfaceSettings\`+fam, registry.ENUMERATE_SUB_KEYS)
				if err != nil {
					continue
				}
				servers, _ := dk.ReadSubKeyNames(-1)
				dk.Close()
				for _, srv := range servers {
					flags := uint64(0)
					if sk, err := registry.OpenKey(registry.LOCAL_MACHINE, root+`\`+guid+`\DohInterfaceSettings\`+fam+`\`+srv, registry.QUERY_VALUE); err == nil {
						flags, _, _ = sk.GetIntegerValue("DohFlags")
						sk.Close()
					}
					name := adapterConnectionName(guid)
					if name == "" {
						name = "an adapter no longer present"
					}
					fmt.Fprintf(&b, "  Encrypted DNS on %s: server %s, DohFlags %#x\n", name, srv, flags)
					n++
				}
			}
		}
	}
	if n == 0 {
		b.WriteString("  Encrypted DNS (Windows 11, per adapter): not set\n")
	}
	return b.String()
}

// reportBrowserPolicies are the browsers' DNS-over-HTTPS policies.
func reportBrowserPolicies() []string {
	var out []string
	for _, root := range []struct {
		k    registry.Key
		name string
	}{{registry.LOCAL_MACHINE, "machine"}, {registry.CURRENT_USER, "user"}} {
		for _, v := range []struct{ path, browser string }{
			{`SOFTWARE\Policies\Google\Chrome`, "Chrome"},
			{`SOFTWARE\Policies\Microsoft\Edge`, "Edge"},
			{`SOFTWARE\Policies\YandexBrowser`, "Yandex Browser"},
			{`SOFTWARE\Policies\BraveSoftware\Brave`, "Brave"},
		} {
			k, err := registry.OpenKey(root.k, v.path, registry.QUERY_VALUE)
			if err != nil {
				continue
			}
			mode, _, _ := k.GetStringValue("DnsOverHttpsMode")
			tmpl, _, _ := k.GetStringValue("DnsOverHttpsTemplates")
			k.Close()
			if mode != "" || tmpl != "" {
				out = append(out, fmt.Sprintf("%s policy (%s): mode %s%s", v.browser, root.name, orDash(mode), templateText(tmpl)))
			}
		}
		if k, err := registry.OpenKey(root.k, `SOFTWARE\Policies\Mozilla\Firefox\DNSOverHTTPS`, registry.QUERY_VALUE); err == nil {
			en, _, errE := k.GetIntegerValue("Enabled")
			u, _, _ := k.GetStringValue("ProviderURL")
			k.Close()
			state := "set"
			if errE == nil {
				state = map[bool]string{true: "on", false: "off"}[en != 0]
			}
			out = append(out, fmt.Sprintf("Firefox policy (%s): DNS over HTTPS %s%s", root.name, state, templateText(u)))
		}
	}
	return out
}
