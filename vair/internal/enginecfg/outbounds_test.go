package enginecfg

import "testing"

func TestSingbox14EarlyDataPath(t *testing.T) {
	for in, want := range map[string]struct {
		path string
		ed   int
	}{
		"/ws?ed=2048":     {"/ws", 2048},
		"/ws?ed=2048&x=1": {"/ws?x=1", 2048},
		"/?ed=2560":       {"/", 2560},
		"/ws":             {"/ws", 0},
		"/ws?ed=abc":      {"/ws?ed=abc", 0},
	} {
		if p, ed := splitEarlyData(in); p != want.path || ed != want.ed {
			t.Errorf("splitEarlyData(%q) = %q %d, want %q %d", in, p, ed, want.path, want.ed)
		}
	}
}

// A port list as sing-box takes it: ranges, a single port as a range of one.
func TestSingboxServerPorts(t *testing.T) {
	for in, want := range map[string]string{
		"20000-30000,443": `["20000:30000","443:443"]`, "443:450": `["443:450"]`, "x,10-5,70000": "null", "": "null",
	} {
		if got := e26ToJSON(singboxServerPorts(in)); got != want {
			t.Errorf("singboxServerPorts(%q) = %s, want %s", in, got, want)
		}
	}
}

// TestXrayShellHttpAuth verifies the xray HTTP inbound gets a Basic-auth account
// when credentials are supplied, and stays open otherwise.
func TestXrayShellHttpAuth(t *testing.T) {
	httpInbound := func(cfg map[string]interface{}) map[string]interface{} {
		return cfg["inbounds"].([]interface{})[0].(map[string]interface{})
	}

	open := new(Options).xrayShell(10819, 10818, Login{}, Login{})
	if _, ok := httpInbound(open)["settings"].(map[string]interface{})["accounts"]; ok {
		t.Fatalf("no creds: http inbound must not carry accounts")
	}

	authed := new(Options).xrayShell(10819, 10818, Login{User: "bob", Pass: "hunter2"}, Login{})
	accts, ok := httpInbound(authed)["settings"].(map[string]interface{})["accounts"].([]interface{})
	if !ok || len(accts) != 1 {
		t.Fatalf("with creds: expected 1 http account, got %v", httpInbound(authed)["settings"])
	}
	a := accts[0].(map[string]interface{})
	if a["user"] != "bob" || a["pass"] != "hunter2" {
		t.Fatalf("http account = %v, want {bob,hunter2}", a)
	}
}

// What a link says for xray and sing-box would stop on, or send to the server
// as it stands: the early data of HTTPUpgrade, and a VMess cipher it has not got.
func TestSingboxLeavesOutWhatItHasNot(t *testing.T) {
	o := new(Options)
	up := o.singboxOutbound(mustNode(t, "vless://"+e26UUID+"@192.0.2.1:443?type=httpupgrade&security=tls&sni=a.com&path=%2Fup%3Fed%3D2560&host=a.com"))
	if tr := up["transport"].(map[string]interface{}); tr["path"] != "/up" {
		t.Errorf("transport %v", tr)
	}
	for scy, want := range map[string]interface{}{"aes-128-gcm": "aes-128-gcm", "none": "none", "aes-256-gcm": nil} {
		n := mustNode(t, e26VmessLink(map[string]interface{}{"v": "2", "add": "192.0.2.1", "port": "443", "id": e26UUID, "aid": "0", "net": "ws", "tls": "tls", "scy": scy}))
		if got := o.singboxOutbound(n)["security"]; got != want {
			t.Errorf("scy=%s: security %v, want %v", scy, got, want)
		}
	}
}

func TestWireGuardKeepAlive(t *testing.T) {
	for q, want := range map[string]interface{}{"": nil, "&keepalive=25": 25, "&persistentkeepalive=15": 15, "&keepalive=off": nil} {
		ep := singboxEndpoint(mustNode(t, "wireguard://"+wgPriv+"@192.0.2.1:51820?publickey="+"bmXOC%2BF1FxEMF9dyiK2H5%2F1SUtzH0JuVo51h2wPfgyo%3D&address=10.0.0.2%2F32"+q))
		if got := ep["peers"].([]interface{})[0].(map[string]interface{})["persistent_keepalive_interval"]; got != want {
			t.Errorf("%q: keepalive %v, want %v", q, got, want)
		}
	}
}
