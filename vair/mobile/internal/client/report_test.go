package client

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"vair/mobile/internal/keeper"
	"vair/mobile/internal/lists"
)

// The report is for others to read: it says what is set and how it goes, and
// names no server, no site and no app.
func TestTheReportNamesNothing(t *testing.T) {
	c, app := newClient(t)
	if got := c.Report(); !strings.Contains(got, "state: not connected") || !strings.Contains(got, "server: none is chosen") {
		t.Errorf("a new Vair:\n%s", got)
	}
	if _, err := c.Add(trojan("secret-server.example.org", "Secret%20name")); err != nil {
		t.Fatal(err)
	}
	if err := c.Set(`{"mode":"bypass_countries","countries":["kz"],"direct":["secret-site.example.com","198.51.100.7"],"apps":["org.secret.app"],
		"tunnelDns":"https://secret-account.dns.example.net/dns-query","directDns":"https://198.51.100.8/secret"}`); err != nil {
		t.Fatal(err)
	}
	s := c.lists.Servers(lists.Own)[0]
	if err := c.Choose(lists.Own, s.Key); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(c.dir, "crash-last.txt"), []byte("panic: secret-site.example.com\n\ngoroutine 5 [running]:\nmain.go:7\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	c.note(keeper.Failed, 0, "secret-server.example.org was not found: 198.51.100.8 does not answer")
	got := c.Report()
	for _, want := range []string{
		"state: failed: (name) was not found: (address) does not answer", "server: trojan tls tcp, chosen by the user", "list: own, 1 servers",
		"mode: bypass_countries kz", "own sites: 0 blocked, 2 direct, 0 through the VPN", "apps past the VPN: 1",
		"DNS through the VPN: another, https", "direct DNS: another, https", "IPv6: blocked", "panic: (name)", "main.go:7",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("no %q", want)
		}
	}
	app.Mu.Lock()
	said := got + strings.Join(app.Lines, "\n")
	app.Mu.Unlock()
	for _, secret := range []string{"secret", "Secret", "198.51.100", "example"} {
		if strings.Contains(said, secret) {
			t.Errorf("it names %q", secret)
		}
	}
	if t.Failed() {
		t.Log(said)
	}
}
