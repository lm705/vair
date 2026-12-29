package core

import (
	"context"
	"errors"
	"net"
	"strconv"
	"testing"
	"time"
)

// fakeDNS answers every A query with ip, on a port of its own.
func fakeDNS(t *testing.T, ip [4]byte) (port string, stop func()) {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		buf := make([]byte, 1500)
		for {
			n, addr, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			_, _ = pc.WriteTo(answerA(buf[:n], ip), addr)
		}
	}()
	return strconv.Itoa(pc.LocalAddr().(*net.UDPAddr).Port), func() { pc.Close() }
}

// answerA answers one: ip to a question for an IPv4 address, nothing to another.
func answerA(q []byte, ip [4]byte) []byte {
	i := 12
	for i < len(q) && q[i] != 0 {
		i += int(q[i]) + 1
	}
	end := i + 5 // the terminating zero, QTYPE, QCLASS
	if end > len(q) {
		return nil
	}
	isA := q[i+1] == 0 && q[i+2] == 1
	resp := []byte{q[0], q[1], 0x81, 0x80, 0, 1, 0, 0, 0, 0, 0, 0}
	if isA {
		resp[7] = 1
	}
	resp = append(resp, q[12:end]...)
	if isA {
		resp = append(resp, 0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, ip[0], ip[1], ip[2], ip[3])
	}
	return resp
}

// The VPN server's name is asked of the resolver the Bootstrap DNS setting
// names — the setting said so, and the lookup went to the system's resolvers
// instead. When that resolver does not answer, the system's are asked.
func TestTheServerNameIsAskedOfTheBootstrapResolver(t *testing.T) {
	forgetServerIPs(t)
	settingsMu.Lock()
	prev := appSettings
	appSettings.DNSLeakProtection = true
	appSettings.BootstrapDNS = "127.0.0.1"
	appSettings.StaticHosts = nil
	settingsMu.Unlock()
	oldPort := bootstrapDNSPort
	defer func() {
		bootstrapDNSPort = oldPort
		bootstrapUnreachableUntil.Store(time.Time{})
		settingsMu.Lock()
		appSettings = prev
		settingsMu.Unlock()
	}()

	port, stop := fakeDNS(t, [4]byte{203, 0, 113, 9})
	bootstrapDNSPort = port
	bootstrapUnreachableUntil.Store(time.Time{})
	ips, err := lookupServerIP(context.Background(), "vpn.example.test")
	if err != nil || len(ips) == 0 || ips[0].String() != "203.0.113.9" {
		t.Fatalf("got %v, %v — the bootstrap resolver was not the one asked", ips, err)
	}

	// Nobody answering there: the system's resolvers are asked instead, and the
	// silence is remembered for a minute. The system resolver is a fake that
	// answers at once — the real one is this machine's network, which took five
	// seconds now and then and made the timing below mean nothing.
	stop()
	sysPort, sysStop := fakeDNS(t, [4]byte{198, 51, 100, 1})
	defer sysStop()
	oldSys := serverResolver
	serverResolver = &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, network, net.JoinHostPort("127.0.0.1", sysPort))
	}}
	defer func() { serverResolver = oldSys }()
	// Answers are cached for a minute; a cached one would stand in for the path.
	forget := func() {
		serverIPCache.Lock()
		serverIPCache.m = map[string]serverIPs{}
		serverIPCache.Unlock()
	}
	forget()
	_, _ = lookupServerIP(context.Background(), "vpn.example.test")
	if !time.Now().Before(bootstrapUnreachableUntil.Load().(time.Time)) {
		t.Fatal("a silent bootstrap resolver was not noticed — the next connection waits on it again")
	}
	forget()
	start := time.Now()
	_, _ = lookupServerIP(context.Background(), "vpn.example.test")
	if d := time.Since(start); d > 2*time.Second {
		t.Errorf("the next lookup waited %v on the silent resolver again", d)
	}
}

// "Bootstrap DNS only": with the bootstrap server silent, the lookup fails and
// the system's resolvers are never asked.
func TestStrictBootstrapNeverAsksTheSystem(t *testing.T) {
	forgetServerIPs(t)
	settingsMu.Lock()
	prev := appSettings
	appSettings.DNSLeakProtection = true
	appSettings.BootstrapStrict = true
	appSettings.BootstrapDNS = "127.0.0.1"
	settingsMu.Unlock()
	oldPort, oldResolver := bootstrapDNSPort, serverResolver
	defer func() {
		bootstrapDNSPort, serverResolver = oldPort, oldResolver
		bootstrapUnreachableUntil.Store(time.Time{})
		settingsMu.Lock()
		appSettings = prev
		settingsMu.Unlock()
	}()
	asked := false
	serverResolver = &net.Resolver{PreferGo: true, Dial: func(context.Context, string, string) (net.Conn, error) {
		asked = true
		return nil, errors.New("the system resolver must not be asked")
	}}
	port, stop := fakeDNS(t, [4]byte{203, 0, 113, 9})
	stop() // nobody answers
	bootstrapDNSPort = port
	// Even with a failure remembered from a non-strict lookup, strict asks the
	// bootstrap server and nothing else.
	bootstrapUnreachableUntil.Store(time.Now().Add(time.Minute))
	if _, err := lookupServerIP(context.Background(), "vpn.example.test"); err == nil {
		t.Fatal("the lookup succeeded with the bootstrap server silent")
	}
	if asked {
		t.Error("strict mode asked the system resolver")
	}
}

// The VPN server's own name goes to Bootstrap DNS with leak protection off too:
// the switch decides how the names behind the tunnel are resolved, not this
// one, and turning it off used to send this name to the provider's resolver.
func TestTheServerNameGoesToBootstrapWithoutLeakProtection(t *testing.T) {
	forgetServerIPs(t)
	settingsMu.Lock()
	prev := appSettings
	appSettings.DNSLeakProtection = false
	appSettings.BootstrapDNS = "127.0.0.1"
	appSettings.StaticHosts = nil
	settingsMu.Unlock()
	oldPort := bootstrapDNSPort
	defer func() {
		bootstrapDNSPort = oldPort
		bootstrapUnreachableUntil.Store(time.Time{})
		settingsMu.Lock()
		appSettings = prev
		settingsMu.Unlock()
	}()
	port, stop := fakeDNS(t, [4]byte{203, 0, 113, 10})
	defer stop()
	bootstrapDNSPort = port
	bootstrapUnreachableUntil.Store(time.Time{})
	ips, err := lookupServerIP(context.Background(), "vpn.example.test")
	if err != nil || len(ips) == 0 || ips[0].String() != "203.0.113.10" {
		t.Fatalf("got %v, %v — with leak protection off the bootstrap resolver was not asked", ips, err)
	}
}

// forgetServerIPs empties the one-minute cache of server addresses, before the
// test and after it: these tests ask for the same name of resolvers that answer
// differently, and a cached answer would stand in for the one being tested. The
// same goes for what is remembered of 127.0.0.1 answering DNS over HTTPS: every
// test here has a server of its own at that address.
func forgetServerIPs(t *testing.T) {
	clear := func() {
		serverIPCache.Lock()
		serverIPCache.m = map[string]serverIPs{}
		serverIPCache.Unlock()
		forgetDoH()
	}
	clear()
	t.Cleanup(clear)
}

// forgetDoH makes 127.0.0.1 a server nothing is known about.
func forgetDoH() {
	dohState.Lock()
	delete(dohState.failed, "127.0.0.1")
	dohState.Unlock()
	settingsMu.Lock()
	appSettings.BootstrapDoHSeen = ""
	settingsMu.Unlock()
}
