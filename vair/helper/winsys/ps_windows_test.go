package winsys

import (
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

// A PowerShell run that does not finish is ended at its limit, not waited on:
// one stuck on a stopping service held a Windows restart for ever.
func TestAStuckPowerShellRunIsCutOff(t *testing.T) {
	start := time.Now()
	_, err := PSFor("Start-Sleep -Seconds 20", 2*time.Second)
	if err == nil || !strings.Contains(err.Error(), "did not finish") {
		t.Fatalf("err = %v", err)
	}
	if d := time.Since(start); d > 10*time.Second {
		t.Fatalf("waited %v for a run limited to 2s", d)
	}
}

// codePoints is what PowerShell is asked to print back: the characters as
// numbers, so the console code page of the output cannot blur what arrived.
func codePoints(s string) string {
	var b strings.Builder
	for i, r := range []rune(s) {
		if i > 0 {
			b.WriteByte(',')
		}
		// PowerShell's [char] is a UTF-16 unit; everything here is in the BMP.
		b.WriteString(strconv.Itoa(int(r)))
	}
	return b.String()
}

// The script travels as plain command-line text now, not base64. What the
// encoding guaranteed has to hold without it: every character of the script
// reaches PowerShell as written — Cyrillic, both kinds of quote, the
// backslash-before-a-quote that the C runtime's rules treat specially, $ and
// the backtick that PowerShell itself would expand, and several lines.
func TestPSArgsCarryTheScriptIntact(t *testing.T) {
	payloads := []string{
		`C:\Users\Пользователь\AppData\Local\Vair\bin\sing-box.exe`,
		`Vair TUN engine`,
		`sing-tun (C:\Program Files\Vair\bin\sing-box.exe)`,
		`кавычки 'одинарные' и "двойные"`,
		`a\"b \\"c\" d\`,
		"$env:PATH `n ${x} @(1) %PATH% ^& | ; < >",
		"строка 1\nстрока 2\r\nстрока 3",
		`ends with a backslash \`,
	}
	for _, p := range payloads {
		// A here-string takes the payload exactly as written; nothing inside it
		// is expanded.
		script := "$s = @'" + NL + p + NL + "'@" + NL + "([int[]][char[]]$s) -join ','"
		out, err := PS(script)
		if err != nil {
			t.Fatalf("%q: %v", p, err)
		}
		// PowerShell keeps a here-string's line breaks as they arrive; compare
		// with \r\n folded to \n on both sides.
		want := codePoints(strings.ReplaceAll(p, "\r\n", "\n"))
		got := strings.ReplaceAll(strings.TrimSpace(out), "13,10", "10")
		if got != want {
			t.Errorf("%q arrived as\n%s\nwant\n%s", p, got, want)
		}
	}
}

// The cmdlets the service and the app call come from Windows' own modules.
// Without -ExecutionPolicy Bypass they must still load under the strictest
// policy a machine has without Group Policy: Restricted, the Windows default.
// Read-only calls only, so the test can run anywhere; set
// VAIR_TEST_PS_RESTRICTED=1 to run it under Restricted for this process alone.
func TestPSRunsOurCmdletsUnderTheDefaultPolicy(t *testing.T) {
	prefix := ""
	if os.Getenv("VAIR_TEST_PS_RESTRICTED") == "1" {
		prefix = "Set-ExecutionPolicy -Scope Process -ExecutionPolicy Restricted -Force" + NL
	}
	script := prefix + `$ErrorActionPreference = 'Stop'
"policy=" + (Get-ExecutionPolicy)
$null = Get-NetFirewallRule -DisplayName 'vair-test-no-such-rule' -ErrorAction SilentlyContinue
$null = Get-NetFirewallApplicationFilter -Program 'C:\vair-test-no-such.exe' -ErrorAction SilentlyContinue
$null = Get-NetFirewallProfile -All
$null = Get-NetConnectionProfile -ErrorAction SilentlyContinue
$null = Get-NetAdapter -Name 'vair-test-no-such-*' -ErrorAction SilentlyContinue
$null = Get-Process -Id $PID
$null = New-Object System.Net.Sockets.UdpClient
[void][Windows.UI.Notifications.ToastNotificationManager,Windows.UI.Notifications,ContentType=WindowsRuntime]
'reached the end'`
	out, err := PS(script)
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if !strings.Contains(out, "reached the end") {
		t.Fatalf("the script stopped early:\n%s", out)
	}
	t.Log(strings.SplitN(strings.TrimSpace(out), "\n", 2)[0])
}

// Every launch builds its command line the same way, and none of it is the
// shape that reads as a payload being started.
func TestPSArgsCarryNoEncodedCommandOrPolicyOverride(t *testing.T) {
	line := strings.Join(PSArgs("Get-Date"), " ")
	for _, bad := range []string{"-EncodedCommand", "-enc", "ExecutionPolicy", "Bypass", "-WindowStyle", "Hidden"} {
		if strings.Contains(strings.ToLower(line), strings.ToLower(bad)) {
			t.Errorf("the PowerShell command line carries %q: %s", bad, line)
		}
	}
	cmd := exec.Command("powershell.exe", PSArgs("'ok'")...)
	Hide(cmd)
	out, err := cmd.CombinedOutput()
	if err != nil || strings.TrimSpace(string(out)) != "ok" {
		t.Fatalf("plain run: %v %q", err, out)
	}
}

// A Vair started from a PowerShell 7 window inherits PSModulePath with 7's
// module folders first. Here a folder of our own stands in for them, with a
// Microsoft.PowerShell.Security that cannot load: the cmdlets must still come
// from Windows PowerShell's own copy.
func TestPSIgnoresAnInheritedModulePath(t *testing.T) {
	dir := t.TempDir()
	mod := filepath.Join(dir, "Microsoft.PowerShell.Security")
	if err := os.MkdirAll(mod, 0o755); err != nil {
		t.Fatal(err)
	}
	manifest := "@{ ModuleVersion = '99.0'; RootModule = 'no-such.dll'; CmdletsToExport = @('Get-ExecutionPolicy') }"
	if err := os.WriteFile(filepath.Join(mod, "Microsoft.PowerShell.Security.psd1"), []byte(manifest), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PSModulePath", dir)
	for _, kv := range PSEnv() {
		if strings.HasPrefix(strings.ToLower(kv), "psmodulepath=") {
			t.Fatalf("PSEnv kept %q", kv)
		}
	}
	out, err := PS("$ErrorActionPreference = 'Stop'" + NL + "\"policy=\" + (Get-ExecutionPolicy)")
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if !strings.Contains(out, "policy=") {
		t.Fatalf("no policy in the output:\n%s", out)
	}
}

// Every quote PowerShell takes for the end of a string stays inside the string:
// a folder's name may hold any of them, and none starts a command.
func TestPSQuoteHoldsEveryQuote(t *testing.T) {
	for _, q := range []string{"'", "\u2018", "\u2019", "\u201a", "\u201b", "\u201c", "\u201d", `"`} {
		s := `C:\a` + q + `; 'ran' #` + q + `b`
		out, err := PS("([int[]][char[]]'" + PSQuote(s) + "') -join ','")
		if err != nil {
			t.Errorf("U+%04X: %v", []rune(q)[0], err)
			continue
		}
		if got := strings.TrimSpace(out); got != codePoints(s) {
			t.Errorf("U+%04X: PowerShell read %s, want %s", []rune(q)[0], got, codePoints(s))
		}
	}
}
