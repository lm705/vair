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
