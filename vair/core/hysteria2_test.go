package core

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os/exec"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"vair/internal/enginecfg"
	"vair/internal/link"
)

const hy2TestPin = "aabbccddeeff00112233445566778899aabbccddeeff00112233445566778899"

// A Hysteria2 link with a certificate pin runs on the engine that checks it,
// and on nothing else — not in a chain either.
func TestHysteria2PinPicksTheEngine(t *testing.T) {
	plain := mustNode(t, "hysteria2://pw@192.0.2.1:443?sni=a.example.com&insecure=1")
	pinned := mustNode(t, "hysteria2://pw@192.0.2.1:443?sni=a.example.com&insecure=1&obfs=gecko&obfs-password=obfs&mport=443,20000-20010&up=20&down=100&pinSHA256="+
		strings.ToUpper(hy2TestPin[:2])+":"+hy2TestPin[2:])
	if e := enginecfg.EngineForNode(plain); e != "singbox" || xrayOutboundForNode(plain) != nil {
		t.Errorf("no pin: engine %s", e)
	}
	if e := enginecfg.EngineForNode(pinned); e != "xray" || singboxOutboundForNode(pinned) != nil {
		t.Errorf("pinned: engine %s, sing-box outbound %v", e, singboxOutboundForNode(pinned))
	}
	want := `{"protocol":"hysteria","settings":{"address":"192.0.2.1","port":443,"version":2},"streamSettings":{` +
		`"finalmask":{"quicParams":{"brutalDown":"100 mbps","brutalUp":"20 mbps"},"udp":[{"settings":{"packetSize":"512-1200","password":"obfs"},"type":"salamander"},` +
		`{"settings":{"interval":"30","mode":"intervalremote","remotePorts":"443-443,20000-20010"},"type":"udphop"}]},` +
		`"hysteriaSettings":{"auth":"pw","version":2},"network":"hysteria","security":"tls",` +
		`"tlsSettings":{"alpn":["h3"],"pinnedPeerCertSha256":"` + hy2TestPin + `","serverName":"a.example.com"}},"tag":"proxy"}`
	if got := e26ToJSON(xrayOutboundForNode(pinned)); got != want {
		t.Errorf("outbound:\n  got  %s\n  want %s", got, want)
	}
	if l := certCheckLabel(pinned); l != "pinned (SHA-256)" {
		t.Errorf("label: %q", l)
	}
	tuic := mustNode(t, "tuic://"+e26UUID+":pw@192.0.2.2:443?sni=b.example.com")
	if e, _ := enginecfg.ChainEngine([]*link.Node{pinned, tuic}); e == "singbox" {
		t.Error("a chain runs a pinned Hysteria2 server on sing-box, which does not check the pin")
	}
	if segs, why := enginecfg.SplitChain([]*link.Node{pinned, tuic}); why != "" || len(segs) != 2 {
		t.Errorf("pinned Hysteria2 then TUIC: %d parts, %s", len(segs), why)
	}
	for q, want := range map[string]string{"pinSHA256=chrome": "pinSHA256=", "ech=not-base64": "ech="} {
		if r := enginecfg.UnsupportedReason(mustNode(t, "hysteria2://pw@192.0.2.1:443?"+q)); !strings.HasPrefix(r, want) {
			t.Errorf("%s: %q", q, r)
		}
	}
	if r := enginecfg.UnsupportedReason(pinned); r != "" {
		t.Errorf("a pinned link is refused: %s", r)
	}
}

// Through real engines: what a pin accepts and refuses, ECH on both of them,
// the obfuscations, and the second place in a chain.
func TestHysteria2ThroughTheEngines(t *testing.T) {
	xray, singbox := e26Engines(t)
	if xray == "" || singbox == "" {
		t.Skip("xray / sing-box not in bin/ (scripts/download-engines.*) and VAIR_TEST_XRAY / VAIR_TEST_SINGBOX unset")
	}
	e26UseEngines(t, xray, singbox)
	var hits atomic.Int64
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hits.Add(1); w.WriteHeader(204) }))
	defer target.Close()
	settingsMu.Lock()
	saved := appSettings
	appSettings.PingTestURL = target.URL + "/generate_204"
	settingsMu.Unlock()
	t.Cleanup(func() { settingsMu.Lock(); appSettings = saved; settingsMu.Unlock() })

	certFile, keyFile, sha := e26SelfSigned(t, t.TempDir(), "hy.example.test")
	out, err := exec.Command(singbox, "generate", "ech-keypair", "public.example.test").Output()
	if err != nil {
		t.Fatal(err)
	}
	config, keys, ok := strings.Cut(string(out), "-----BEGIN ECH KEYS-----")
	if !ok {
		t.Fatalf("ech-keypair printed %q", out)
	}
	var ech string
	for _, l := range strings.Split(config, "\n") {
		if l = strings.TrimSpace(l); l != "" && !strings.HasPrefix(l, "-----") {
			ech += l
		}
	}
	echKey := []string{"-----BEGIN ECH KEYS-----"}
	for _, l := range strings.Split(keys, "\n") {
		if l = strings.TrimSpace(l); l != "" {
			echKey = append(echKey, l)
		}
	}
	server := func(obfs string, withECH bool) string {
		port := e26FreePort(t)
		tls := map[string]interface{}{"enabled": true, "alpn": []string{"h3"}, "certificate_path": certFile, "key_path": keyFile}
		if withECH {
			tls["ech"] = map[string]interface{}{"enabled": true, "key": echKey}
		}
		in := map[string]interface{}{"type": "hysteria2", "listen": "127.0.0.1", "listen_port": port, "tls": tls,
			"users": []interface{}{map[string]interface{}{"password": "hy"}}}
		if obfs != "" {
			in["obfs"] = map[string]interface{}{"type": obfs, "password": "obfs-pass"}
		}
		probe := e26FreePort(t) // a TCP port that says the server is up
		e26Server(t, singbox, []string{"run", "--disable-color", "-c"}, map[string]interface{}{
			"log":       map[string]interface{}{"level": "warn"},
			"inbounds":  []interface{}{in, map[string]interface{}{"type": "socks", "listen": "127.0.0.1", "listen_port": probe}},
			"outbounds": []interface{}{map[string]interface{}{"type": "direct"}},
		}, probe)
		return "hysteria2://hy@127.0.0.1:" + itoa(port) + "?sni=hy.example.test&"
	}
	plain, sala, gecko, withECH := server("", false), server("salamander", false), server("gecko", false), server("", true)
	wrong := strings.Repeat("11", 32)
	for _, c := range []struct {
		name, raw, engine string
		works             bool
	}{
		{"pinned", plain + "pinSHA256=" + sha, "xray", true},
		{"pinned, insecure=1", plain + "insecure=1&pinSHA256=" + sha, "xray", true},
		{"another certificate", plain + "pinSHA256=" + wrong, "xray", false},
		{"another certificate, insecure=1", plain + "insecure=1&pinSHA256=" + wrong, "xray", false},
		{"self-signed, no pin", plain, "singbox", false},
		{"pinned, with a speed", plain + "up=20&down=100&pinSHA256=" + sha, "xray", true},
		{"with a speed", plain + "up=20&down=100&insecure=1", "singbox", true},
		{"pinned, salamander", sala + "obfs=salamander&obfs-password=obfs-pass&pinSHA256=" + sha, "xray", true},
		{"pinned, gecko", gecko + "obfs=gecko&obfs-password=obfs-pass&pinSHA256=" + sha, "xray", true},
		{"gecko", gecko + "obfs=gecko&obfs-password=obfs-pass&insecure=1", "singbox", true},
		{"pinned, ECH", withECH + "ech=" + strings.ReplaceAll(ech, "+", "%2B") + "&pinSHA256=" + sha, "xray", true},
		{"ECH", withECH + "ech=" + strings.ReplaceAll(ech, "+", "%2B") + "&insecure=1", "singbox", true},
		// The proof that ECH is asked for at all: a server without it refuses.
		{"ECH at a server without it", plain + "ech=" + strings.ReplaceAll(ech, "+", "%2B") + "&insecure=1", "singbox", false},
		{"pinned, ECH at a server without it", plain + "ech=" + strings.ReplaceAll(ech, "+", "%2B") + "&pinSHA256=" + sha, "xray", false},
	} {
		t.Run(c.name, func(t *testing.T) {
			n := mustNode(t, c.raw)
			if got := enginecfg.EngineForNode(n); got != c.engine {
				t.Fatalf("engine %s, want %s", got, c.engine)
			}
			if r := enginecfg.UnsupportedReason(n); r != "" {
				t.Fatalf("refused: %s", r)
			}
			before := hits.Load()
			err := withEngine(context.Background(), n, 6*time.Second, func(ctx context.Context, tr *http.Transport) error { _, e := measurePing(ctx, tr); return e })
			if reached := hits.Load() > before; (err == nil && reached) != c.works {
				t.Fatalf("err %v, the target reached: %v; want it to work: %v", err, reached, c.works)
			}
			if other := strings.HasPrefix(c.name, "another certificate"); errors.Is(err, errOtherCertificate) != other || serverHasOtherCertificate(context.Background(), c.raw) != other {
				t.Errorf("err %v — another certificate: %v", err, other)
			}
		})
	}
}

// Port hopping on xray: the address in the link is not where the server
// listens, and the connection moves between the ports while it is up.
func TestHysteria2HoppingOnXray(t *testing.T) {
	xray, singbox := e26Engines(t)
	if xray == "" || singbox == "" {
		t.Skip("xray / sing-box not in bin/ (scripts/download-engines.*) and VAIR_TEST_XRAY / VAIR_TEST_SINGBOX unset")
	}
	certFile, keyFile, sha := e26SelfSigned(t, t.TempDir(), "hy.example.test")
	port, probe := e26FreePort(t), e26FreePort(t)
	e26Server(t, singbox, []string{"run", "--disable-color", "-c"}, map[string]interface{}{
		"log": map[string]interface{}{"level": "warn"},
		"inbounds": []interface{}{
			map[string]interface{}{"type": "hysteria2", "listen": "127.0.0.1", "listen_port": port,
				"users": []interface{}{map[string]interface{}{"password": "hy"}},
				"obfs":  map[string]interface{}{"type": "salamander", "password": "obfs-pass"},
				"tls":   map[string]interface{}{"enabled": true, "alpn": []string{"h3"}, "certificate_path": certFile, "key_path": keyFile}},
			map[string]interface{}{"type": "socks", "listen": "127.0.0.1", "listen_port": probe}},
		"outbounds": []interface{}{map[string]interface{}{"type": "direct"}},
	}, probe)
	ports, used := hopForwarder(t, port, 12) // picked at random: of three, the same one came up for half a minute

	n := mustNode(t, "hysteria2://hy@127.0.0.1:9?sni=hy.example.test&obfs=salamander&obfs-password=obfs-pass&pinSHA256="+sha+"&mport="+ports)
	httpPort := e26FreePort(t)
	cfg := buildXrayConfigForNode(n, httpPort, 0)
	// A move every 5 seconds rather than every 30.
	mask := cfg["outbounds"].([]interface{})[0].(map[string]interface{})["streamSettings"].(map[string]interface{})["finalmask"].(map[string]interface{})["udp"].([]interface{})
	mask[len(mask)-1].(map[string]interface{})["settings"].(map[string]interface{})["interval"] = "5"
	e26Server(t, xray, []string{"run", "-c"}, cfg, httpPort)

	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(204) }))
	defer target.Close()
	proxy, _ := url.Parse("http://127.0.0.1:" + itoa(httpPort))
	tr := &http.Transport{Proxy: http.ProxyURL(proxy)}
	defer tr.CloseIdleConnections()
	failed := 0
	// Until the connection has moved to another port, and a second longer.
	end := time.Now().Add(30 * time.Second)
	for moved := false; time.Now().Before(end); time.Sleep(200 * time.Millisecond) {
		if !moved && used() > 1 {
			moved, end = true, time.Now().Add(time.Second)
		}
		resp, err := (&http.Client{Transport: tr, Timeout: 5 * time.Second}).Get(target.URL)
		if err != nil || resp.StatusCode != 204 {
			failed++
			continue
		}
		resp.Body.Close()
	}
	if u := used(); u < 2 || failed > 0 {
		t.Errorf("%d of the ports carried traffic, %d requests failed", u, failed)
	}
}

// hopForwarder is the server side of port hopping: n UDP ports that all lead to
// one, as the redirect rule on a server does. used is how many carried traffic.
func hopForwarder(t *testing.T, to, n int) (ports string, used func() int) {
	t.Helper()
	server := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: to}
	var mu sync.Mutex
	type path struct {
		in   *net.UDPConn
		addr *net.UDPAddr
	}
	// By the client's port: the server sees one address for one client, whatever
	// port the client came in on, and the answer leaves by the last one.
	last := map[string]*path{}
	out := map[string]*net.UDPConn{}
	seen := map[int]bool{}
	var list []string
	for i := 0; i < n; i++ {
		in, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { in.Close() })
		list = append(list, itoa(in.LocalAddr().(*net.UDPAddr).Port))
		go func() {
			buf := make([]byte, 2048)
			for {
				k, from, err := in.ReadFromUDP(buf)
				if err != nil {
					return
				}
				mu.Lock()
				seen[i] = true
				key := from.String()
				last[key] = &path{in, from}
				c := out[key]
				if c == nil {
					if c, err = net.DialUDP("udp4", nil, server); err != nil {
						mu.Unlock()
						continue
					}
					out[key] = c
					go func() {
						b := make([]byte, 2048)
						for {
							k, err := c.Read(b)
							if err != nil {
								return
							}
							mu.Lock()
							p := last[key]
							mu.Unlock()
							p.in.WriteToUDP(b[:k], p.addr) //nolint:errcheck
						}
					}()
				}
				mu.Unlock()
				c.Write(buf[:k]) //nolint:errcheck
			}
		}()
	}
	t.Cleanup(func() {
		mu.Lock()
		defer mu.Unlock()
		for _, c := range out {
			c.Close()
		}
	})
	return strings.Join(list, ","), func() int { mu.Lock(); defer mu.Unlock(); return len(seen) }
}

// xray accepts the configs a pinned link ends in, alone and in a chain.
func TestHysteria2ConfigsPassTheCheck(t *testing.T) {
	xray, _ := e26Engines(t)
	if xray == "" {
		t.Skip("xray not in bin/ (scripts/download-engines.*) and VAIR_TEST_XRAY unset")
	}
	n := mustNode(t, "hysteria2://hy-pass@192.0.2.1:443?sni=a.example.com&obfs=salamander&obfs-password=obfs-pass&mport=443,20000-20010&up=20&down=100&pinSHA256="+hy2TestPin)
	if msg := e26Check(t, "xray", xray, buildXrayConfigForNode(n, 18888, 18889)); msg != "" {
		t.Errorf("xray: %s", msg)
	}
	ss := mustNode(t, "ss://YWVzLTEyOC1nY206cGFzcw@192.0.2.3:8388")
	for _, c := range [][]*link.Node{{ss, n}, {n, ss}} {
		if msg := e26Check(t, "xray", xray, buildXrayChainConfig(c, 18888, 18889)); msg != "" {
			t.Errorf("xray chain: %s", msg)
		}
	}
}
