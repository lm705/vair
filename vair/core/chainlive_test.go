package core

import (
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"vair/internal/enginecfg"
	"vair/internal/link"
)

// A chain over the two engines carries traffic in either order, with a login on
// the local proxy and without one. Real engines on loopback: an entry and an
// exit server of each kind, the exit handing everything to the test's page.
//
// The next hop is named by its address and shows a TLS name that leads
// elsewhere, as most Hysteria2 and REALITY servers do: the first half has to
// go to the address.
func TestSplitChainCarriesTrafficLive(t *testing.T) {
	xray, singbox := e26Engines(t)
	if xray == "" || singbox == "" {
		t.Skip("xray / sing-box not in bin/ (scripts/download-engines.*) and VAIR_TEST_XRAY / VAIR_TEST_SINGBOX unset")
	}
	useDatabasesBeside(t, xray)
	e26UseEngines(t, xray, singbox)
	page := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { fmt.Fprint(w, "through the chain") }))
	defer page.Close()
	target := strings.TrimPrefix(page.URL, "http://")
	_, tport, _ := strings.Cut(target, ":")
	pagePort, _ := strconv.Atoi(tport)

	type m = map[string]interface{}
	type l = []interface{}
	cert, key, _ := e26SelfSigned(t, t.TempDir(), "elsewhere.test")
	vEntry, vExit, hEntry, hExit := e26FreePort(t), e26FreePort(t), e26FreePort(t), e26FreePort(t)
	vless := func(tag string, port int) m {
		return m{"tag": tag, "listen": "127.0.0.1", "port": port, "protocol": "vless",
			"settings":       m{"clients": l{m{"id": e26UUID}}, "decryption": "none"},
			"streamSettings": m{"network": "ws", "wsSettings": m{"path": "/ws"}}}
	}
	local := l{m{"action": "allow", "ip": []string{"127.0.0.0/8"}}}
	e26Server(t, xray, []string{"run", "-c"}, m{
		"log":      m{"loglevel": "warning"},
		"inbounds": l{vless("entry", vEntry), vless("exit", vExit)},
		"outbounds": l{
			m{"tag": "on", "protocol": "freedom", "settings": m{"finalRules": local}},
			m{"tag": "page", "protocol": "freedom", "settings": m{"redirect": target, "finalRules": local}},
			m{"tag": "home", "protocol": "freedom", "settings": m{"redirect": "127.0.0.1:" + strconv.Itoa(hExit), "finalRules": local}},
		},
		"routing": m{"rules": l{
			m{"type": "field", "inboundTag": []string{"exit"}, "outboundTag": "page"},
			m{"type": "field", "ip": []string{"10.77.0.1"}, "outboundTag": "home"},
		}},
	}, vEntry, vExit)
	hy2 := func(tag string, port int) m {
		return m{"tag": tag, "type": "hysteria2", "listen": "127.0.0.1", "listen_port": port,
			"users": l{m{"password": "hy"}},
			"tls":   m{"enabled": true, "alpn": []string{"h3"}, "certificate_path": cert, "key_path": key}}
	}
	ready := e26FreePort(t) // a TCP listener, to know the server is up
	e26Server(t, singbox, []string{"run", "--disable-color", "-c"}, m{
		"log":       m{"level": "warn"},
		"inbounds":  l{hy2("entry", hEntry), hy2("exit", hExit), m{"type": "socks", "listen": "127.0.0.1", "listen_port": ready}},
		"outbounds": l{m{"type": "direct"}},
		"route":     m{"rules": l{m{"inbound": []string{"exit"}, "action": "route-options", "override_address": "127.0.0.1", "override_port": pagePort}}},
	}, ready)

	v := func(port int) *link.Node {
		return mustNode(t, "vless://"+e26UUID+"@127.0.0.1:"+strconv.Itoa(port)+"?type=ws&path=%2Fws")
	}
	h := func(host string, port int) *link.Node {
		return mustNode(t, "hysteria2://hy@"+host+":"+strconv.Itoa(port)+"?sni=elsewhere.test&insecure=1")
	}
	for _, c := range []struct {
		name  string
		nodes []*link.Node
	}{
		{"xray first", []*link.Node{v(vEntry), h("127.0.0.1", hExit)}},
		{"xray first, then the network behind it", []*link.Node{v(vEntry), h("10.77.0.1", hExit)}},
		{"sing-box first", []*link.Node{h("127.0.0.1", hEntry), v(vExit)}},
	} {
		for _, login := range []string{"", "someone"} {
			t.Run(c.name+" login "+strconv.FormatBool(login != ""), func(t *testing.T) {
				segs, why := enginecfg.SplitChain(c.nodes)
				if why != "" || len(segs) != 2 {
					t.Fatalf("split: %v %s", segs, why)
				}
				withProxySettings(t, func(s *AppSettings) {
					s.SocksAuth, s.SocksUser, s.SocksPass = login != "", login, "secret"
					s.HttpAuth, s.HttpUser, s.HttpPass = login != "", login, "secret"
				})
				bridge, httpPort, socksPort := e26FreePort(t), e26FreePort(t), e26FreePort(t)
				s := proxySession(segs[1].Engine)
				for i, half := range []struct {
					cfg  m
					port int
				}{{s.ChainUpstream(segs[0], bridge), bridge}, {s.ChainDownstream(segs[1], httpPort, socksPort, bridge), httpPort}} {
					engine, err := startEngine(segs[i].Engine, half.cfg, "chain-test")
					if err != nil {
						t.Fatalf("half %d: %v", i+1, err)
					}
					defer engine.stop()
					if err := engine.listening(t.Context(), half.port, 8*time.Second); err != nil {
						t.Fatalf("half %d: %v", i+1, err)
					}
				}
				proxy := &url.URL{Scheme: "http", Host: "127.0.0.1:" + strconv.Itoa(httpPort)}
				if login != "" {
					proxy.User = url.UserPassword(login, "secret")
				}
				tr := &http.Transport{Proxy: http.ProxyURL(proxy)}
				defer tr.CloseIdleConnections()
				resp, err := (&http.Client{Transport: tr, Timeout: 8 * time.Second}).Get("http://chain.example/")
				if err != nil {
					t.Fatal(err)
				}
				defer resp.Body.Close()
				if b, _ := io.ReadAll(resp.Body); string(b) != "through the chain" {
					t.Fatalf("HTTP %d %q", resp.StatusCode, b)
				}
			})
		}
	}
}

// useDatabasesBeside points a session's xray at the databases in its folder.
func useDatabasesBeside(t *testing.T, xray string) {
	t.Helper()
	dir := filepath.Dir(xray)
	if geo, _ := filepath.Glob(filepath.Join(dir, "geo*.dat")); len(geo) < 2 {
		t.Skip("xray's databases are not beside it")
	}
	SetBinDir(dir)
	t.Cleanup(func() { SetBinDir("") })
}

// Both halves of an xhttp server behind another one go through the first: the
// download half has socket options of its own, and used to dial its address
// straight from this machine.
func TestADownloadHalfStaysInTheChainLive(t *testing.T) {
	xray, _ := e26Engines(t)
	if xray == "" {
		t.Skip("xray not in bin/ (scripts/download-engines.*) and VAIR_TEST_XRAY unset")
	}
	useDatabasesBeside(t, xray)
	e26UseEngines(t, xray, xray)
	page := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { fmt.Fprint(w, "through the chain") }))
	defer page.Close()

	type m = map[string]interface{}
	type l = []interface{}
	exit, viaChain := e26FreePort(t), make(chan string, 64)
	e26Server(t, xray, []string{"run", "-c"}, m{
		"log": m{"loglevel": "warning"},
		"inbounds": l{m{"listen": "127.0.0.1", "port": exit, "protocol": "vless",
			"settings":       m{"clients": l{m{"id": e26UUID}}, "decryption": "none"},
			"streamSettings": m{"network": "xhttp", "xhttpSettings": m{"path": "/x"}}}},
		"outbounds": l{m{"protocol": "freedom", "settings": m{
			"redirect":   strings.TrimPrefix(page.URL, "http://"),
			"finalRules": l{m{"action": "allow", "ip": []string{"127.0.0.0/8"}}}}}},
	}, exit)
	// The first server is an HTTP proxy: it says who was dialled through it, and
	// takes the two halves, by their addresses, to the one server there is.
	first := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		viaChain <- r.Host
		up, err := net.Dial("tcp", "127.0.0.1:"+strconv.Itoa(exit))
		if err != nil {
			t.Error(err)
			return
		}
		down, _, err := http.NewResponseController(w).Hijack()
		if err != nil {
			t.Error(err)
			return
		}
		fmt.Fprint(down, "HTTP/1.1 200 OK\r\n\r\n")
		go func() { io.Copy(up, down); up.Close() }()
		io.Copy(down, up)
		down.Close()
	}))
	defer first.Close()

	extra := url.QueryEscape(`{"downloadSettings":{"address":"10.77.0.2","port":80,"network":"xhttp","security":"none","xhttpSettings":{"path":"/x"}}}`)
	nodes := []*link.Node{
		mustNode(t, first.URL),
		mustNode(t, "vless://"+e26UUID+"@10.77.0.1:80?type=xhttp&path=%2Fx&mode=packet-up&extra="+extra),
	}
	httpPort := e26FreePort(t)
	withProxySettings(t, func(s *AppSettings) { s.HttpAuth, s.SocksAuth = false, false })
	engine, err := startEngine("xray", proxySession("xray").Xray(nodes, httpPort, e26FreePort(t)), "chain-test")
	if err != nil {
		t.Fatal(err)
	}
	defer engine.stop()
	if err := engine.listening(t.Context(), httpPort, 8*time.Second); err != nil {
		t.Fatal(err)
	}
	tr := &http.Transport{Proxy: http.ProxyURL(&url.URL{Scheme: "http", Host: "127.0.0.1:" + strconv.Itoa(httpPort)})}
	defer tr.CloseIdleConnections()
	resp, err := (&http.Client{Transport: tr, Timeout: 8 * time.Second}).Get("http://chain.example/")
	if err != nil {
		t.Error(err)
	} else {
		if b, _ := io.ReadAll(resp.Body); string(b) != "through the chain" {
			t.Errorf("HTTP %d %q", resp.StatusCode, b)
		}
		resp.Body.Close()
	}
	dialled := map[string]bool{}
	for len(viaChain) > 0 {
		dialled[<-viaChain] = true
	}
	if !dialled["10.77.0.1:80"] || !dialled["10.77.0.2:80"] {
		t.Errorf("through the first server: %v, want both halves", dialled)
	}
}
