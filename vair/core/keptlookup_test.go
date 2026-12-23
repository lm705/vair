package core

import (
	"context"
	"errors"
	"net"
	"strings"
	"testing"
	"time"

	"vair/internal/netprobe"
)

// Between two servers a Linux block lets out only the service, so the service
// asks for the next one's address. When it gets no answer the system's resolver
// is not asked instead, and that is no reason to go past the bootstrap server
// once the block is gone.
func TestUnderABlockTheServiceAsksForTheServer(t *testing.T) {
	forgetServerIPs(t)
	settingsMu.Lock()
	seen, strict := appSettings.BootstrapDoHSeen, appSettings.BootstrapStrict
	appSettings.BootstrapStrict = false
	settingsMu.Unlock()
	oldWay, oldResolver := underBlockLookups, serverResolver
	t.Cleanup(func() {
		underBlockLookups, serverResolver = oldWay, oldResolver
		settingsMu.Lock()
		appSettings.BootstrapDoHSeen, appSettings.BootstrapStrict = seen, strict
		settingsMu.Unlock()
	})
	system := 0
	serverResolver = &net.Resolver{PreferGo: true, Dial: func(context.Context, string, string) (net.Conn, error) {
		system++
		return nil, errors.New("not to be asked")
	}}
	var answer error
	asked := 0
	underBlockLookups = func() (bootstrapWay, bool) {
		ask := func(_ context.Context, _, host string) ([]net.IP, error) {
			asked++
			if answer != nil {
				return nil, answer
			}
			return []net.IP{net.IPv4(198, 51, 100, 7)}, nil
		}
		return bootstrapWay{https: ask, plain: ask}, true
	}

	bootstrapUnreachableUntil.Store(time.Now().Add(time.Minute)) // counts for nothing here
	t.Cleanup(func() { bootstrapUnreachableUntil.Store(time.Time{}) })
	ips, err := lookupServerIP(context.Background(), "a.example.test")
	if err != nil || len(ips) != 1 || asked != 1 {
		t.Fatalf("%v, %v, asked %d times", ips, err, asked)
	}

	bootstrapUnreachableUntil.Store(time.Time{})
	answer = errors.New("timed out")
	if _, err := lookupServerIP(context.Background(), "b.example.test"); err == nil || !strings.Contains(err.Error(), "kill-switch") {
		t.Errorf("no answer: %v", err)
	}
	if !bootstrapUnreachableUntil.Load().(time.Time).IsZero() {
		t.Error("the bootstrap server is passed over because of the block")
	}
	answer = netprobe.ErrNoSuchHost
	if _, err := lookupServerIP(context.Background(), "c.example.test"); !netprobe.NoSuchHost(err) {
		t.Errorf("a name that does not exist: %v", err)
	}
	if system != 0 {
		t.Errorf("the system's resolver was asked %d times", system)
	}
}
