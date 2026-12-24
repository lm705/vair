package winsys

import (
	"net"
	"os"
	"os/exec"
	"strings"
	"testing"
)

// The firewall rules' whole cycle on a real firewall: what a TUN connect on the
// system stack opens, what the teardown closes, and the two sharing rules.
// Changes the machine's firewall, so only where asked to and elevated:
// VAIR_TEST_FIREWALL=1, in a test VM.
func TestFirewallRulesCycleOnThisMachine(t *testing.T) {
	if os.Getenv("VAIR_TEST_FIREWALL") != "1" {
		t.Skip("changes the firewall: set VAIR_TEST_FIREWALL=1 (elevated, test machine only)")
	}
	singbox := `C:\Program Files\Vair Test\bin\sing-box.exe`
	iface := ""
	if ifs, err := net.Interfaces(); err == nil {
		for _, i := range ifs {
			if i.Flags&net.FlagLoopback == 0 && i.Flags&net.FlagUp != 0 {
				iface = i.Name
				break
			}
		}
	}
	if iface == "" {
		t.Fatal("no interface to scope the rule to")
	}
	count := func(name string) int {
		out, _ := PS("(Get-NetFirewallRule -DisplayName '" + PSQuote(name) + "' -ErrorAction SilentlyContinue | Measure-Object).Count")
		return atoiTrim(out)
	}
	t.Cleanup(func() {
		PS("Remove-NetFirewallRule -DisplayName '" + PSQuote(EngineRule) + "','" + PSQuote(SingTunRule(singbox)) + "' -ErrorAction SilentlyContinue") //nolint:errcheck
		exec.Command("netsh", "advfirewall", "firewall", "delete", "rule", "name="+RemoteRule).Run()                                                  //nolint:errcheck
		exec.Command("netsh", "advfirewall", "firewall", "delete", "rule", "name="+LANProxyRule).Run()                                                //nolint:errcheck
	})

	// sing-box registers its own rule when the tunnel comes up; ours replaces it.
	if _, err := PS("New-NetFirewallRule -DisplayName '" + PSQuote(SingTunRule(singbox)) + "' -Direction Inbound -Action Allow -Program '" + PSQuote(singbox) + "' | Out-Null"); err != nil {
		t.Fatalf("planting sing-box's rule: %v", err)
	}
	if e, k := RuleExists(SingTunRule(singbox)); !e || !k {
		t.Fatalf("a rule PowerShell made is not seen by RuleExists: %v %v", e, k)
	}
	if err := EnsureEngineRule(singbox, iface); err != nil {
		t.Fatalf("EnsureEngineRule: %v", err)
	}
	if n := count(EngineRule); n != 1 {
		t.Fatalf("engine rules after the connect: %d, want 1", n)
	}
	if n := count(SingTunRule(singbox)); n != 0 {
		t.Fatalf("sing-box's own rule survived the connect: %d", n)
	}
	out, _ := PS("$r = Get-NetFirewallRule -DisplayName '" + EngineRule + "'; " +
		"$r.Group; $r.Direction; $r.Action; $r.Profile; " +
		"($r | Get-NetFirewallApplicationFilter).Program; ($r | Get-NetFirewallInterfaceFilter).InterfaceAlias")
	for _, want := range []string{EngineRuleGroup, "Inbound", "Allow", "Any", singbox, iface} {
		if !strings.Contains(out, want) {
			t.Errorf("the engine rule lacks %q:\n%s", want, out)
		}
	}
	// A second connect replaces it rather than adding another.
	if err := EnsureEngineRule(singbox, iface); err != nil {
		t.Fatal(err)
	}
	if n := count(EngineRule); n != 1 {
		t.Fatalf("engine rules after a reconnect: %d, want 1", n)
	}
	RemoveEngineRule(singbox)
	if n := count(EngineRule); n != 0 {
		t.Fatalf("the teardown left the engine rule: %d", n)
	}
	RemoveEngineRule(singbox) // nothing there: no error, nothing started

	// The sharing rules: made with netsh, removed whole — every rule of the name.
	EnsureRemoteRule(19999, `C:\Program Files\Vair Test\Vair.exe`)
	EnsureLANProxyRule(19998, 19997, `C:\Program Files\Vair Test\Vair.exe`, singbox)
	if e, k := RuleExists(RemoteRule); !e || !k {
		t.Fatalf("a rule netsh made is not seen by RuleExists: %v %v", e, k)
	}
	if n := count(LANProxyRule); n != 4 {
		t.Fatalf("LAN proxy rules: %d, want 4 (TCP and UDP for two programs)", n)
	}
	RemoveRemoteRule()
	RemoveLANProxyRule()
	if n := count(RemoteRule) + count(LANProxyRule); n != 0 {
		t.Fatalf("sharing rules left after removal: %d", n)
	}
	RemoveRemoteRule()
	RemoveLANProxyRule()
}

// Every rule for the shared proxy names a program and admits the local subnet
// only; with no program to name there is no rule.
func TestLANProxyRulesNameThePrograms(t *testing.T) {
	rules := lanProxyRules(10819, 10818, `C:\Vair\Vair.exe`, "", `C:\Vair\bin\sing-box.exe`)
	if len(rules) != 4 {
		t.Fatalf("%d rules, want 4", len(rules))
	}
	for _, r := range rules {
		line := strings.Join(r, " ")
		if !strings.Contains(line, `program=C:\Vair\`) || !strings.Contains(line, remoteScope) || !strings.Contains(line, trusted) {
			t.Errorf("a rule open to too much: %s", line)
		}
		if strings.Contains(line, "protocol=TCP") != strings.Contains(line, "localport=10819,10818") {
			t.Errorf("the ports belong to the TCP rules: %s", line)
		}
	}
	if r := lanProxyRules(10819, 10818); len(r) != 0 {
		t.Errorf("rules without a program: %v", r)
	}
}

func atoiTrim(s string) int {
	n := 0
	for _, c := range strings.TrimSpace(s) {
		if c < '0' || c > '9' {
			break
		}
		n = n*10 + int(c-'0')
	}
	return n
}
