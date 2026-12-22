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
		dohState.Lock()
		delete(dohState.works, "127.0.0.1")
		dohState.Unlock()
	})
	bootstrapDoHURL = func(string) string { return doh.URL + "/dns-query" }
	c := doh.Client()
	c.Timeout = 2 * time.Second
	bootstrapDoHClient = c
	bootstrapDNSPort = port
	dohState.Lock()
	delete(dohState.works, "127.0.0.1")
	dohState.Unlock()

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

func TestDNSAnswerParsing(t *testing.T) {
	q, err := dnsQueryA("a.example.com")
	if err != nil {
		t.Fatal(err)
	}
	ans := append([]byte(nil), q...)
	ans[2] |= 0x80
	binary.BigEndian.PutUint16(ans[6:], 2)
	// a CNAME first (skipped), then the address
	ans = append(ans, 0xc0, 0x0c, 0, 5, 0, 1, 0, 0, 0, 60, 0, 2, 0xc0, 0x0c)
	ans = append(ans, 0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 192, 0, 2, 1)
	ips, err := dnsAnswersA(ans)
	if err != nil || len(ips) != 1 || ips[0].String() != "192.0.2.1" {
		t.Fatalf("%v %v", ips, err)
	}
	if _, err := dnsAnswersA(ans[:20]); err == nil {
		t.Fatal("a truncated answer parsed")
	}
	if _, err := dnsQueryA("bad..name"); err == nil {
		t.Fatal("an empty label was accepted")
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
		dohState.Lock()
		delete(dohState.works, "127.0.0.1")
		dohState.Unlock()
	})
	// Nothing answers: no DoH server, and plain DNS on a port nobody listens on.
	bootstrapDoHURL = func(string) string { return "https://127.0.0.1:1/dns-query" }
	bootstrapDNSPort = "1"
	n, err := link.ParseNode("vless://00000000-0000-0000-0000-000000000000@cannot-resolve.example.test:443?security=none#t")
	if err != nil {
		t.Fatal(err)
	}
	ran := false
	err = withEngine(n, time.Second, func(int, *http.Transport) error { ran = true; return nil })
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
		dohState.Lock()
		delete(dohState.works, "127.0.0.1")
		dohState.Unlock()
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
		dohState.Lock()
		delete(dohState.works, "127.0.0.1")
		dohState.Unlock()
	})
	bootstrapDoHURL = func(string) string { return doh.URL + "/dns-query" }
	c := doh.Client()
	c.Timeout = 2 * time.Second
	bootstrapDoHClient = c
	bootstrapDNSPort = port
	bootstrapUnreachableUntil.Store(time.Time{})
	dohState.Lock()
	delete(dohState.works, "127.0.0.1")
	dohState.Unlock()

	_, err = lookupServerIP(context.Background(), "no-such-server.example.test")
	if !dnsNotFound(err) {
		t.Fatalf("err = %v, want the bootstrap server's 'no such host'", err)
	}
	if time.Now().Before(bootstrapUnreachableUntil.Load().(time.Time)) {
		t.Fatal("an answer was taken for a silent server — the system resolver is asked next")
	}
	time.Sleep(200 * time.Millisecond)
	if n := plain.Load(); n != 0 {
		t.Fatalf("the name was asked again in plain DNS (%d queries)", n)
	}
	dohState.Lock()
	works := dohState.works["127.0.0.1"]
	dohState.Unlock()
	if !works {
		t.Fatal("the server that answered over DoH was marked as not speaking it")
	}
}
