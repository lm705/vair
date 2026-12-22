package core

import (
	"context"
	"encoding/binary"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"vair/internal/link"

	"vair/internal/netprobe"
)

// The VPN server's name is asked over DNS over HTTPS; a server that has
// answered that way is never quietly asked in plain DNS instead.
func TestTheBootstrapLookupIsEncrypted(t *testing.T) {
	forgetServerIPs(t)
	var failing atomic.Bool
	doh := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if failing.Load() || r.Method != http.MethodPost || r.Header.Get("Content-Type") != "application/dns-message" {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		q, _ := io.ReadAll(r.Body)
		ans := append([]byte(nil), q...)
		ans[2] |= 0x80                         // a response
		binary.BigEndian.PutUint16(ans[6:], 1) // one answer
		ans = append(ans, 0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 198, 51, 100, 7)
		w.Header().Set("Content-Type", "application/dns-message")
		w.Write(ans)
	}))
	defer doh.Close()

	// Plain DNS on the same server: counted, so a downgrade cannot hide.
	var plain atomic.Int32
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	go func() {
		buf := make([]byte, 512)
		for {
			if _, _, err := pc.ReadFrom(buf); err != nil {
				return
			}
			plain.Add(1)
		}
	}()
	_, port, _ := net.SplitHostPort(pc.LocalAddr().String())

	oldURL, oldClient, oldPort := bootstrapDoHURL, bootstrapDoHClient, bootstrapDNSPort
	t.Cleanup(func() {
		bootstrapDoHURL, bootstrapDoHClient, bootstrapDNSPort = oldURL, oldClient, oldPort
		forgetDoH()
	})
	bootstrapDoHURL = func(string) string { return doh.URL + "/dns-query" }
	c := doh.Client()
	c.Timeout = 2 * time.Second
	bootstrapDoHClient = c
	bootstrapDNSPort = port
	forgetDoH()

	ips, err := lookupBootstrap(context.Background(), "127.0.0.1", "vpn.example.test")
	if err != nil || len(ips) != 1 || ips[0].String() != "198.51.100.7" {
		t.Fatalf("over DoH: %v %v", ips, err)
	}
	failing.Store(true)
	if _, err := lookupBootstrap(context.Background(), "127.0.0.1", "vpn.example.test"); err == nil {
		t.Fatal("a failing DoH server gave an answer")
	}
	time.Sleep(200 * time.Millisecond)
	if n := plain.Load(); n != 0 {
		t.Fatalf("%d plain DNS queries — the name went out in the clear after DoH had worked", n)
	}
}

// A test of a configuration resolves its server's name through the bootstrap
// path — never the engine through the system's DNS client — and a name that
// cannot be resolved that way stops the test before any engine starts.
func TestATestResolvesTheServerItself(t *testing.T) {
	forgetServerIPs(t)
	oldURL, oldPort := bootstrapDoHURL, bootstrapDNSPort
	settingsMu.Lock()
	oldStrict, oldBoot := appSettings.BootstrapStrict, appSettings.BootstrapDNS
	appSettings.BootstrapStrict, appSettings.BootstrapDNS = true, "127.0.0.1"
	settingsMu.Unlock()
	t.Cleanup(func() {
		bootstrapDoHURL, bootstrapDNSPort = oldURL, oldPort
		settingsMu.Lock()
		appSettings.BootstrapStrict, appSettings.BootstrapDNS = oldStrict, oldBoot
		settingsMu.Unlock()
		forgetDoH()
	})
	// Nothing answers: no DoH server, and plain DNS on a port nobody listens on.
	bootstrapDoHURL = func(string) string { return "https://127.0.0.1:1/dns-query" }
	bootstrapDNSPort = "1"
	n, err := link.ParseNode("vless://00000000-0000-0000-0000-000000000000@cannot-resolve.example.test:443?security=none#t")
	if err != nil {
		t.Fatal(err)
	}
	ran := false
	err = withEngine(context.Background(), n, time.Second, func(context.Context, *http.Transport) error { ran = true; return nil })
	if err == nil || !strings.Contains(err.Error(), "resolve") || ran {
		t.Fatalf("err=%v ran=%v — the test went ahead without the bootstrap lookup", err, ran)
	}
}

// The second lookup of the same server within a minute is answered from the
// cache, not by another exchange with the bootstrap server.
func TestServerAddressesAreCachedBriefly(t *testing.T) {
	forgetServerIPs(t)
	var asked atomic.Int32
	doh := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		asked.Add(1)
		q, _ := io.ReadAll(r.Body)
		ans := append([]byte(nil), q...)
		ans[2] |= 0x80
		binary.BigEndian.PutUint16(ans[6:], 1)
		ans = append(ans, 0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 198, 51, 100, 8)
		w.Header().Set("Content-Type", "application/dns-message")
		w.Write(ans)
	}))
	defer doh.Close()
	oldURL, oldClient := bootstrapDoHURL, bootstrapDoHClient
	settingsMu.Lock()
	oldStrict, oldBoot := appSettings.BootstrapStrict, appSettings.BootstrapDNS
	appSettings.BootstrapStrict, appSettings.BootstrapDNS = true, "127.0.0.1"
	settingsMu.Unlock()
	t.Cleanup(func() {
		bootstrapDoHURL, bootstrapDoHClient = oldURL, oldClient
		settingsMu.Lock()
		appSettings.BootstrapStrict, appSettings.BootstrapDNS = oldStrict, oldBoot
		settingsMu.Unlock()
		forgetDoH()
	})
	bootstrapDoHURL = func(string) string { return doh.URL + "/dns-query" }
	c := doh.Client()
	c.Timeout = 2 * time.Second
	bootstrapDoHClient = c
	for i := 0; i < 3; i++ {
		ips, err := lookupServerIP(context.Background(), "Cached.Example.Test")
		if err != nil || len(ips) != 1 || ips[0].String() != "198.51.100.8" {
			t.Fatalf("lookup %d: %v %v", i, ips, err)
		}
	}
	if n := asked.Load(); n != 1 {
		t.Fatalf("the bootstrap server was asked %d times for one name", n)
	}
}

// "No such name" from the bootstrap server is the answer: the name is not then
// asked again in plain DNS, or of the system's resolver, and the server is not
// marked as one that cannot speak DoH.
func TestANameThatDoesNotExistIsNotAskedElsewhere(t *testing.T) {
	forgetServerIPs(t)
	doh := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q, _ := io.ReadAll(r.Body)
		ans := append([]byte(nil), q...)
		ans[2] |= 0x80
		ans[3] = (ans[3] &^ 0x0f) | 3 // NXDOMAIN
		w.Header().Set("Content-Type", "application/dns-message")
		w.Write(ans)
	}))
	defer doh.Close()
	var plain atomic.Int32
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	go func() {
		buf := make([]byte, 512)
		for {
			if _, _, err := pc.ReadFrom(buf); err != nil {
				return
			}
			plain.Add(1)
		}
	}()
	_, port, _ := net.SplitHostPort(pc.LocalAddr().String())
	oldURL, oldClient, oldPort := bootstrapDoHURL, bootstrapDoHClient, bootstrapDNSPort
	settingsMu.Lock()
	oldStrict, oldBoot := appSettings.BootstrapStrict, appSettings.BootstrapDNS
	appSettings.BootstrapStrict, appSettings.BootstrapDNS = false, "127.0.0.1"
	settingsMu.Unlock()
	t.Cleanup(func() {
		bootstrapDoHURL, bootstrapDoHClient, bootstrapDNSPort = oldURL, oldClient, oldPort
		settingsMu.Lock()
		appSettings.BootstrapStrict, appSettings.BootstrapDNS = oldStrict, oldBoot
		settingsMu.Unlock()
		bootstrapUnreachableUntil.Store(time.Time{})
		forgetDoH()
	})
	bootstrapDoHURL = func(string) string { return doh.URL + "/dns-query" }
	c := doh.Client()
	c.Timeout = 2 * time.Second
	bootstrapDoHClient = c
	bootstrapDNSPort = port
	bootstrapUnreachableUntil.Store(time.Time{})
	forgetDoH()

	_, err = lookupServerIP(context.Background(), "no-such-server.example.test")
	if !netprobe.NoSuchHost(err) {
		t.Fatalf("err = %v, want the bootstrap server's 'no such host'", err)
	}
	if time.Now().Before(bootstrapUnreachableUntil.Load().(time.Time)) {
		t.Fatal("an answer was taken for a silent server — the system resolver is asked next")
	}
	time.Sleep(200 * time.Millisecond)
	if n := plain.Load(); n != 0 {
		t.Fatalf("the name was asked again in plain DNS (%d queries)", n)
	}
	if !speaksDoH("127.0.0.1") {
		t.Fatal("the server that answered over DoH was marked as not speaking it")
	}
}

// A server known to speak DNS over HTTPS is never asked in plain DNS, from the
// very first lookup on; one of the user's own is, while HTTPS has never worked
// there, and is tried over HTTPS again later. The first failure used to settle
// it for the rest of the run, for every server.
func TestPlainDNSOnlyWhereHTTPSNeverWorked(t *testing.T) {
	forgetServerIPs(t)
	const known = "9.9.9.9"
	oldURL, oldPort := bootstrapDoHURL, bootstrapDNSPort
	t.Cleanup(func() { bootstrapDoHURL, bootstrapDNSPort = oldURL, oldPort })
	var tried atomic.Int32
	bootstrapDoHURL = func(string) string { tried.Add(1); return "https://127.0.0.1:1/dns-query" }
	port, stop := fakeDNS(t, [4]byte{203, 0, 113, 9})
	defer stop()
	bootstrapDNSPort = port

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	for i := 0; i < 2; i++ {
		if ips, err := lookupBootstrap(ctx, known, "vpn.example.test"); err == nil || !strings.Contains(err.Error(), "DNS over HTTPS") {
			t.Fatalf("lookup %d at %s: %v %v", i, known, ips, err)
		}
	}
	if n := tried.Load(); n != 4 {
		t.Errorf("DNS over HTTPS tried %d times in two lookups, want 4", n)
	}

	// The user's own server: plain DNS after HTTPS failed, and no waiting on
	// HTTPS at the next lookup.
	tried.Store(0)
	for i := 0; i < 2; i++ {
		if ips, err := lookupBootstrap(ctx, "127.0.0.1", "vpn.example.test"); err != nil || len(ips) != 1 {
			t.Fatalf("lookup %d at the user's server: %v %v", i, ips, err)
		}
	}
	if n := tried.Load(); n != 1 {
		t.Errorf("DNS over HTTPS tried %d times, want once", n)
	}
	dohState.Lock()
	dohState.failed["127.0.0.1"] = time.Now().Add(-dohRetryAfter - time.Second)
	dohState.Unlock()
	_, _ = lookupBootstrap(ctx, "127.0.0.1", "vpn.example.test")
	if n := tried.Load(); n != 2 {
		t.Errorf("DNS over HTTPS was not tried again after %v", dohRetryAfter)
	}

	// Once it has answered over HTTPS, that is remembered with the settings and
	// holds after a restart, when nothing else is known.
	noteSpeaksDoH("127.0.0.1")
	if ips, err := lookupBootstrap(ctx, "127.0.0.1", "vpn.example.test"); err == nil {
		t.Errorf("asked in plain DNS after HTTPS had worked: %v", ips)
	}
}

// A server whose name has only an IPv6 address is found, over HTTPS and in
// plain DNS; its name used to be "no such host".
func TestAServerWithOnlyIPv6IsFound(t *testing.T) {
	forgetServerIPs(t)
	want := net.ParseIP("2001:db8::7")
	answer := func(q []byte) []byte { // a DNS answer: AAAA only
		end := 12
		for q[end] != 0 {
			end += int(q[end]) + 1
		}
		end += 5
		ans := append([]byte(nil), q[:end]...)
		copy(ans[2:], []byte{0x81, 0x80, 0, 1, 0, 0, 0, 0, 0, 0})
		if q[end-3] == netprobe.TypeAAAA {
			ans[7] = 1
			ans = append(ans, 0xc0, 0x0c, 0, netprobe.TypeAAAA, 0, 1, 0, 0, 0, 60, 0, 16)
			ans = append(ans, want...)
		}
		return ans
	}
	doh := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q, _ := io.ReadAll(r.Body)
		w.Write(answer(q))
	}))
	defer doh.Close()
	oldURL, oldClient := bootstrapDoHURL, bootstrapDoHClient
	t.Cleanup(func() { bootstrapDoHURL, bootstrapDoHClient = oldURL, oldClient })
	bootstrapDoHURL = func(string) string { return doh.URL }
	bootstrapDoHClient = doh.Client()
	if ips, err := lookupBootstrap(context.Background(), "9.9.9.9", "v6.example.test"); err != nil || len(ips) != 1 || !ips[0].Equal(want) {
		t.Errorf("over HTTPS: %v %v", ips, err)
	}

	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	go func() {
		buf := make([]byte, 1500)
		for {
			n, addr, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			_, _ = pc.WriteTo(answer(buf[:n]), addr)
		}
	}()
	r := &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, network, pc.LocalAddr().String())
	}}
	if ips, err := lookupIP(context.Background(), r, "v6.example.test"); err != nil || len(ips) != 1 || !ips[0].Equal(want) {
		t.Errorf("in plain DNS: %v %v", ips, err)
	}
}
