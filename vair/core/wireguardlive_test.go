package core

import (
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// askedNames is a DNS server that gives every name one address and remembers
// what it was asked.
func askedNames(t *testing.T, answer net.IP) (port int, asked func() []string) {
	t.Helper()
	c, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	var mu sync.Mutex
	var names []string
	go func() {
		buf := make([]byte, 1500)
		for {
			n, from, err := c.ReadFrom(buf)
			if err != nil {
				return
			}
			q := buf[:n]
			var labels []string
			i := 12
			for i < n && q[i] != 0 {
				labels = append(labels, string(q[i+1:i+1+int(q[i])]))
				i += 1 + int(q[i])
			}
			end := i + 5
			r := append([]byte{}, q[:end]...)
			copy(r[2:12], []byte{0x81, 0x80, 0, 1, 0, 0, 0, 0, 0, 0})
			if binary.BigEndian.Uint16(q[i+1:]) == 1 { // A
				r[7] = 1
				r = append(append(r, 0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4), answer.To4()...)
			}
			mu.Lock()
			names = append(names, strings.Join(labels, "."))
			mu.Unlock()
			c.WriteTo(r, from)
		}
	}()
	return c.LocalAddr().(*net.UDPAddr).Port, func() []string {
		mu.Lock()
		defer mu.Unlock()
		return slices.Clone(names)
	}
}

// A WireGuard server carries a test and a proxy session, and the names of the
// sites are asked through it: the only resolver that knows them is behind it. A
// server that is not there fails the test, which used to go around it.
func TestWireGuardCarriesTheNamesTooLive(t *testing.T) {
	xray, singbox := e26Engines(t)
	if singbox == "" {
		t.Skip("sing-box not in bin/ (scripts/download-engines.*) and VAIR_TEST_SINGBOX unset")
	}
	e26UseEngines(t, xray, singbox)
	page := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { fmt.Fprint(w, "through the VPN") }))
	defer page.Close()
	pagePort := page.Listener.Addr().(*net.TCPAddr).Port
	dnsPort, asked := askedNames(t, net.IPv4(198, 51, 100, 7))

	key := func() (private, public string) {
		k, err := ecdh.X25519().GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		return base64.StdEncoding.EncodeToString(k.Bytes()), base64.StdEncoding.EncodeToString(k.PublicKey().Bytes())
	}
	serverKey, serverPub := key()
	clientKey, clientPub := key()
	wgPort, ready := e26FreePort(t), e26FreePort(t)
	type m = map[string]interface{}
	type l = []interface{}
	to := func(match m, port int) m {
		match["action"], match["override_address"], match["override_port"] = "route-options", "127.0.0.1", port
		return match
	}
	e26Server(t, singbox, []string{"run", "--disable-color", "-c"}, m{
		"log": m{"level": "warn"},
		"endpoints": l{m{"type": "wireguard", "tag": "wg", "address": []string{"10.9.0.1/24"}, "private_key": serverKey, "listen_port": wgPort,
			"peers": l{m{"public_key": clientPub, "allowed_ips": []string{"10.9.0.2/32"}}}}},
		"inbounds":  l{m{"type": "socks", "listen": "127.0.0.1", "listen_port": ready}}, // to know the server is up
		"outbounds": l{m{"type": "direct"}},
		"route":     m{"rules": l{to(m{"port": 53}, dnsPort), to(m{"port": 80}, pagePort)}},
	}, ready)
	withProxySettings(t, func(s *AppSettings) {
		s.RemoteDNS = "udp://198.51.100.53"
		s.PingTestURL = "http://ping.behind-the-vpn.example/"
	})
	wg := func(port int) string {
		return fmt.Sprintf("wireguard://%s@127.0.0.1:%d?publickey=%s&address=10.9.0.2/32", url.QueryEscape(clientKey), port, url.QueryEscape(serverPub))
	}
	ping := func(raw string) (int64, error) {
		ms := int64(-1)
		err := withEngine(t.Context(), mustNode(t, raw), pingTestBudget(), func(ctx context.Context, tr *http.Transport) (err error) {
			ms, err = measurePing(ctx, tr)
			return err
		})
		return ms, err
	}

	if ms, err := ping(wg(wgPort)); err != nil || ms < 0 {
		t.Errorf("ping: %d ms, %v", ms, err)
	}
	if got := asked(); !slices.Contains(got, "ping.behind-the-vpn.example") {
		t.Errorf("the server's resolver was asked for %q", got)
	}
	if ms, err := ping(wg(e26FreePort(t))); err == nil {
		t.Errorf("a server that is not there answered in %d ms", ms)
	}

	httpPort, socksPort := e26FreePort(t), e26FreePort(t)
	engine, err := startEngine("singbox", buildSingboxProxyConfig(mustNode(t, wg(wgPort)), httpPort, socksPort), "wireguard-test")
	if err != nil {
		t.Fatal(err)
	}
	defer engine.stop()
	if err := engine.listening(t.Context(), 8*time.Second, httpPort, socksPort); err != nil {
		t.Fatal(err)
	}
	tr := &http.Transport{Proxy: http.ProxyURL(&url.URL{Scheme: "http", Host: "127.0.0.1:" + strconv.Itoa(httpPort)})}
	defer tr.CloseIdleConnections()
	resp, err := (&http.Client{Transport: tr, Timeout: 8 * time.Second}).Get("http://site.behind-the-vpn.example/")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if b, _ := io.ReadAll(resp.Body); string(b) != "through the VPN" {
		t.Errorf("HTTP %d %q", resp.StatusCode, b)
	}
	if got := asked(); !slices.Contains(got, "site.behind-the-vpn.example") {
		t.Errorf("the server's resolver was asked for %q", got)
	}
}
