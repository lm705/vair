package osutil

import (
	"os/exec"
	"strconv"
	"strings"
	"testing"
	"time"

	"vair/helper/winsys"
)

// The first version passed the text as PowerShell parameters, which -Command
// does not bind — the toast was raised with two empty strings and nobody saw
// anything. This runs the real script the real way.
func TestWindowsToastActuallyRuns(t *testing.T) {
	if testing.Short() {
		t.Skip("shows a toast on the desktop")
	}
	script := notifyScript("Vair", "Проверка уведомления — 'кавычки' и юникод")
	if !strings.Contains(script, "'Проверка уведомления — ''кавычки'' и юникод'") {
		t.Fatalf("the text is not quoted the way PowerShell reads it:\n%s", script)
	}
	cmd := exec.Command("powershell.exe", winsys.PSArgs(script+"\n'ok'")...)
	done := make(chan struct{})
	var out []byte
	var err error
	go func() { out, err = cmd.CombinedOutput(); close(done) }()
	select {
	case <-done:
	case <-time.After(30 * time.Second):
		t.Fatal("powershell did not finish")
	}
	if err != nil {
		t.Fatalf("powershell: %v (%s)", err, out)
	}
	if !strings.Contains(string(out), "ok") {
		t.Errorf("script did not reach its end: %q", out)
	}
}

// The toast's text goes inside the script, on the command line, and has to come
// out of WinRT's XML the way it went in — Russian, quotes, a dash — without
// showing anything: the script runs to the point of building the notification
// and prints the XML's characters as numbers instead of raising it.
func TestToastTextArrivesIntact(t *testing.T) {
	title, body := "Vair — сервер", `Не отвечает: "Нидерланды" 'NL-1' $x`
	script := notifyScript(title, body)
	show := "[Windows.UI.Notifications.ToastNotificationManager]::CreateToastNotifier('" + notifyAppID + "').Show([Windows.UI.Notifications.ToastNotification]::new($x))"
	if !strings.Contains(script, show) {
		t.Fatalf("the script no longer raises the toast the way this test expects:\n%s", script)
	}
	script = strings.Replace(script, show, "([int[]][char[]]$x.GetXml()) -join ','", 1)
	// Without the catch-all, so a failure to build the notification is seen.
	script = strings.TrimSuffix(strings.TrimPrefix(script, "try{"), "}catch{}")
	cmd := exec.Command("powershell.exe", winsys.PSArgs("$ErrorActionPreference = 'Stop'\n"+script)...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("powershell: %v (%s)", err, out)
	}
	var xml strings.Builder
	for _, n := range strings.Split(strings.TrimSpace(string(out)), ",") {
		c, err := strconv.Atoi(strings.TrimSpace(n))
		if err != nil {
			t.Fatalf("output is not the XML's characters: %q", out)
		}
		xml.WriteRune(rune(c))
	}
	// GetXml escapes markup characters; compare what survives that unchanged.
	for _, want := range []string{"Vair — сервер", "Не отвечает: ", "Нидерланды", "NL-1", "$x"} {
		if !strings.Contains(xml.String(), want) {
			t.Errorf("%q is missing from the toast:\n%s", want, xml.String())
		}
	}
}
