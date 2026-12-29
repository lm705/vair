package core

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"
)

// withProbeURL points the live probe at a test server for one test.
func withProbeURL(t *testing.T, url string) {
	t.Helper()
	prev := autoProbeURL
	autoProbeURL = url
	t.Cleanup(func() { autoProbeURL = prev })
}

func fakeProxySession(t *testing.T, port int, name string) *connManager {
	t.Helper()
	cm := &connManager{}
	cm.state = ConnState{
		Session: 1, Status: ConnConnected, Mode: ModeProxy, EntryName: name,
		ConnRaw: "vless://x@example.com:443#" + name, HTTPPort: port, StartedAt: time.Now(),
	}
	return cm
}

// A session is "connected" when something goes through it, in either mode. The
// check was TUN-only, so a proxy whose server answers nothing kept its listener
// up and its "connected" on screen while every request behind it hung.
func TestAProxySessionThatCarriesNothingIsEnded(t *testing.T) {
	withProbeURL(t, "http://probe.invalid/generate_204")

	// A port nobody is listening on: the probe cannot get through, which is what
	// a proxy with a dead server behind it comes to.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	ln.Close()

	cm := fakeProxySession(t, port, "dead")
	if err := verifyCarriesTraffic(context.Background(), cm, 1, ModeProxy, true); err == nil {
		t.Error("a proxy that carries nothing was accepted as working")
	}
	if st := cm.snap().Status; st == ConnConnected {
		t.Errorf("status = %s, want the session ended rather than left connected", st)
	}
}

// With the engine gone there is nobody to ask, and nothing to tell the user but
// that. The news of an engine in the service comes in as connectionLost, which
// the connect under way keeps waiting.
func TestAnEngineThatEndsDuringTheCheckEndsIt(t *testing.T) {
	withProbeURL(t, "http://probe.invalid/generate_204")
	ln, err := net.Listen("tcp", "127.0.0.1:0") // takes connections and says nothing
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	port := ln.Addr().(*net.TCPAddr).Port

	for name, breaks := range map[string]func(cm *connManager, engine *engineProc){
		"the engine stopped": func(_ *connManager, engine *engineProc) { close(engine.gone) },
		"the tunnel engine stopped unexpectedly": func(cm *connManager, _ *engineProc) {
			connectionLost("the tunnel engine stopped unexpectedly", func(c *connManager) bool { return c == cm })
		},
	} {
		cm := fakeProxySession(t, port, "x")
		engine := &engineProc{name: "xray", gone: make(chan struct{})}
		l := newLeg("x")
		l.engines = []*engineProc{engine}
		cm.legs = newLegSwitch(l)
		was := state.conn
		state.conn = cm
		start := time.Now()
		cm.actionMu.Lock()
		go func() {
			time.Sleep(100 * time.Millisecond)
			breaks(cm, engine)
		}()
		err := verifyCarriesTraffic(context.Background(), cm, 1, ModeProxy, true)
		cm.actionMu.Unlock()
		if err == nil || !strings.HasPrefix(err.Error(), name) {
			t.Errorf("%s: %v", name, err)
		}
		if took := time.Since(start); took > 3*time.Second {
			t.Errorf("%s: the check went on for %v", name, took)
		}
		time.Sleep(50 * time.Millisecond)
		if st := cm.snap().Status; st == ConnConnected {
			t.Errorf("%s: the session is still connected", name)
		}
		state.conn = was
	}
}

// The other half: a proxy that answers is left alone, and quickly — its first
// request goes out without the pause TUN needs for its routes, so an ordinary
// connect is not slowed down by the check.
func TestAWorkingProxySessionIsLeftAloneAndFast(t *testing.T) {
	// A fake proxy: Go sends absolute-form requests to a proxy, and this answers
	// every one of them the way the probe endpoint would.
	fake := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	defer fake.Close()
	withProbeURL(t, "http://probe.invalid/generate_204")

	_, portStr, err := net.SplitHostPort(fake.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil {
		t.Fatal(err)
	}

	cm := fakeProxySession(t, port, "alive")
	start := time.Now()
	if err := verifyCarriesTraffic(context.Background(), cm, 1, ModeProxy, true); err != nil {
		t.Fatal("a working proxy was torn down:", err)
	}
	if took := time.Since(start); took > 700*time.Millisecond {
		t.Errorf("the check took %v — a working proxy must not pay TUN's settling pause", took)
	}
	if st := cm.snap().Status; st != ConnConnected {
		t.Errorf("status = %s, want the session left alone", st)
	}
}

// The block goes on before the session is put to the question, so a check that
// ends the session cannot hand the machine back to its ordinary connection.
// When it is holding, the row has to say so: otherwise the user goes looking
// for a network fault that is the program's own doing.
func TestTheNoTrafficMessageSaysWhenTrafficIsBlocked(t *testing.T) {
	for _, tc := range []struct {
		mode    ConnMode
		blocked bool
		want    []string
	}{
		{ModeTUN, false, []string{"tunnel", "no traffic"}},
		{ModeProxy, false, []string{"proxy", "no traffic"}},
		{ModeTUN, true, []string{"tunnel", "blocked", "disconnect"}},
		{ModeProxy, true, []string{"proxy", "blocked", "disconnect"}},
	} {
		msg := noTrafficMessage(tc.mode, tc.blocked)
		for _, want := range tc.want {
			if !strings.Contains(msg, want) {
				t.Errorf("%s blocked=%v: %q does not mention %q", tc.mode, tc.blocked, msg, want)
			}
		}
		if !tc.blocked && strings.Contains(msg, "blocked") {
			t.Errorf("%s: %q mentions a block that is not held", tc.mode, msg)
		}
	}
}
