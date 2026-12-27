package core

import (
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// TestSourceFetchRoutesThroughProxy is the regression test for "sources must be
// fetched THROUGH the tunnel when connected in proxy mode": it stands up a fake
// origin and a fake local HTTP proxy, marks the connection as connected in
// ModeProxy on the proxy's port, and asserts the subscription fetch reaches the
// origin via the proxy (absolute-form GET), not directly.
func TestSourceFetchRoutesThroughProxy(t *testing.T) {
	var direct, proxied atomic.Int32

	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		direct.Add(1)
		fmt.Fprint(w, "vless://u@h:443?type=tcp#direct")
	}))
	defer origin.Close()

	// Minimal HTTP forward proxy: answers absolute-form GETs itself (no real
	// upstream dial needed — we just need proof the request came through here).
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasPrefix(r.RequestURI, "http://") {
			w.WriteHeader(400)
			return
		}
		proxied.Add(1)
		fmt.Fprint(w, "vless://u@h:443?type=tcp#via-proxy")
	}))
	defer proxy.Close()

	_, portStr, _ := net.SplitHostPort(proxy.Listener.Addr().String())
	var proxyPort int
	fmt.Sscanf(portStr, "%d", &proxyPort)

	// Fake "connected in proxy mode on that port".
	cm := state.conn
	cm.mu.Lock()
	saved := cm.state
	cm.state = ConnState{Status: ConnConnected, Mode: ModeProxy, HTTPPort: proxyPort}
	cm.mu.Unlock()
	defer func() { cm.mu.Lock(); cm.state = saved; cm.mu.Unlock() }()

	lines, _, err := fetchURLMeta(origin.URL)
	if err != nil {
		t.Fatalf("fetchURLMeta: %v", err)
	}
	if proxied.Load() == 0 {
		t.Fatalf("fetch did NOT go through the proxy (direct=%d, proxied=%d, lines=%v)",
			direct.Load(), proxied.Load(), lines)
	}
	if direct.Load() != 0 {
		t.Fatalf("fetch ALSO hit the origin directly (direct=%d)", direct.Load())
	}
	if len(lines) != 1 || !strings.Contains(lines[0], "via-proxy") {
		t.Fatalf("expected the proxy's response body, got %v", lines)
	}

	// The dedicated source-fetch port must be PREFERRED over the public one
	// (its inbound is pinned to the proxy outbound; the public port is subject
	// to the routing-mode rules).
	srcProxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		proxied.Add(1)
		fmt.Fprint(w, "vless://u@h:443?type=tcp#via-src-port")
	}))
	defer srcProxy.Close()
	_, sp, _ := net.SplitHostPort(srcProxy.Listener.Addr().String())
	var srcPort int
	fmt.Sscanf(sp, "%d", &srcPort)
	cm.mu.Lock()
	cm.state = ConnState{Status: ConnConnected, Mode: ModeProxy, HTTPPort: proxyPort, SrcFetchPort: srcPort}
	cm.mu.Unlock()
	lines, _, err = fetchURLMeta(origin.URL)
	if err != nil {
		t.Fatalf("fetchURLMeta via src port: %v", err)
	}
	if len(lines) != 1 || !strings.Contains(lines[0], "via-src-port") {
		t.Fatalf("expected the src-fetch port to be preferred, got %v", lines)
	}

	// And when NOT connected, the fetch must go direct.
	cm.mu.Lock()
	cm.state = ConnState{Status: ConnIdle}
	cm.mu.Unlock()
	proxied.Store(0)
	direct.Store(0)
	if _, _, err := fetchURLMeta(origin.URL); err != nil {
		t.Fatalf("direct fetchURLMeta: %v", err)
	}
	if direct.Load() == 0 || proxied.Load() != 0 {
		t.Fatalf("disconnected fetch should be direct (direct=%d proxied=%d)", direct.Load(), proxied.Load())
	}
	_ = time.Second
}

// TestInjectSourceFetchInbound checks both engine flavours: the inbound is
// appended and the pin rule lands FIRST (first match wins).
func TestInjectSourceFetchInbound(t *testing.T) {
	xray := map[string]interface{}{
		"inbounds": []interface{}{map[string]interface{}{"tag": "http"}},
		"routing": map[string]interface{}{
			"rules": []interface{}{map[string]interface{}{"type": "field", "outboundTag": "direct"}},
		},
	}
	injectSourceFetchInbound(xray, 12345, newSrcFetchLogin())
	inb := xray["inbounds"].([]interface{})
	if len(inb) != 2 || inb[1].(map[string]interface{})["tag"] != "src-fetch" {
		t.Fatalf("xray inbound not appended: %v", inb)
	}
	rules := xray["routing"].(map[string]interface{})["rules"].([]interface{})
	first := rules[0].(map[string]interface{})
	if first["outboundTag"] != "proxy" || first["inboundTag"].([]string)[0] != "src-fetch" {
		t.Fatalf("xray pin rule not first: %v", rules)
	}

	sb := map[string]interface{}{
		"inbounds": []interface{}{map[string]interface{}{"tag": "http-in"}},
		"route": map[string]interface{}{
			"rules": []interface{}{map[string]interface{}{"outbound": "direct"}},
		},
	}
	injectSourceFetchInboundSingbox(sb, 12345, newSrcFetchLogin(), configNode("singbox"))
	sbRules := sb["route"].(map[string]interface{})["rules"].([]interface{})
	sbFirst := sbRules[0].(map[string]interface{})
	if sbFirst["outbound"] != "proxy" || sbFirst["inbound"].([]string)[0] != "src-fetch" {
		t.Fatalf("sing-box pin rule not first: %v", sbRules)
	}

	// Over WireGuard the subscription's name is looked up first, through the VPN.
	wg := map[string]interface{}{"route": map[string]interface{}{"rules": []interface{}{}}}
	key := strings.Repeat("A", 43) + "="
	injectSourceFetchInboundSingbox(wg, 12345, newSrcFetchLogin(), mustNode(t, "wireguard://"+key+"@192.0.2.1:51820?publickey="+key+"&address=10.0.0.2/32"))
	b, _ := json.Marshal(wg["route"])
	if got, want := string(b), `{"rules":[{"action":"resolve","inbound":["src-fetch"],"server":"dns-remote"},{"action":"reject","ip_cidr":["0.0.0.0/32","::/128"]},{"inbound":["src-fetch"],"outbound":"proxy"}]}`; got != want {
		t.Errorf("over WireGuard: %s, want %s", got, want)
	}
}
