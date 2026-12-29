package core

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"regexp"
	"strings"
	"testing"
	"time"

	"vair/internal/link"
)

// runFakeEngine makes this test binary an engine when it is started as one:
// "run -c <configuration>". What it does is in the server's address.
func runFakeEngine() {
	if os.Getenv("VAIR_FAKE_ENGINE_RUN") == "" || len(os.Args) != 4 || os.Args[1] != "run" {
		return
	}
	data, _ := os.ReadFile(os.Args[3])
	cfg := string(data)
	switch {
	case strings.Contains(cfg, fakeRefuses):
		for i := range 40 {
			fmt.Fprintf(os.Stderr, "FATAL[0000] line %d of the reason\n", i+1)
		}
		os.Exit(1)
	case strings.Contains(cfg, fakeHangs):
		time.Sleep(time.Minute)
		os.Exit(0)
	}
	var c struct {
		Inbounds []struct {
			Protocol, Type string
			Port           int
			ListenPort     int `json:"listen_port"` // sing-box's name for it
		}
	}
	json.Unmarshal(data, &c) //nolint:errcheck // no inbounds, and the test says so
	for _, in := range c.Inbounds {
		if in.Protocol == "http" || in.Type == "http" {
			go http.ListenAndServe(fmt.Sprintf("127.0.0.1:%d", in.Port+in.ListenPort), http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { //nolint:errcheck
				fakeAnswer(w, r, cfg)
			}))
		}
		if in.Protocol == "socks" || in.Type == "socks" {
			time.AfterFunc(20*time.Millisecond, func() { // real ones open their ports one after another
				ln, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", in.Port+in.ListenPort))
				for err == nil {
					_, err = ln.Accept()
				}
			})
		}
	}
	if strings.Contains(cfg, fakeDies) {
		time.Sleep(3 * time.Second)
		os.Exit(3)
	}
	time.Sleep(time.Minute)
	os.Exit(0)
}

// fakeAnswer is what comes out of a running one: the name of its server, once or
// for as long as somebody reads, or the check's plain yes.
func fakeAnswer(w http.ResponseWriter, r *http.Request, cfg string) {
	server := regexp.MustCompile(`192\.0\.2\.\d+`).FindString(cfg)
	dead := func() bool {
		_, err := os.Stat(os.Getenv("VAIR_FAKE_DEAD"))
		return err == nil && server == fakeMortal
	}
	if dead() {
		<-r.Context().Done() // takes the question and says nothing
		return
	}
	switch {
	case server == fakeSilent:
		w.WriteHeader(http.StatusBadGateway)
	case strings.HasSuffix(r.URL.Path, "/who"):
		fmt.Fprint(w, server)
	case strings.HasSuffix(r.URL.Path, "/stream"):
		for r.Context().Err() == nil {
			if r.URL.RawQuery != "outlives" && dead() {
				<-r.Context().Done()
				return
			}
			fmt.Fprintln(w, server)
			w.(http.Flusher).Flush()
			time.Sleep(20 * time.Millisecond)
		}
	default:
		w.WriteHeader(http.StatusNoContent)
	}
}

// Servers for runFakeEngine; any other works.
const (
	fakeRefuses = "192.0.2.10"
	fakeHangs   = "192.0.2.11"
	fakeDies    = "192.0.2.12"
	fakeWorks   = "192.0.2.13"
	fakeSecond  = "192.0.2.14"
	fakeSilent  = "192.0.2.15"
	fakeThird   = "192.0.2.16"
	fakeMortal  = "192.0.2.18" // until the file named in VAIR_FAKE_DEAD is there
)

func fakeLink(server, name string) string {
	return "trojan://secret@" + server + ":443#" + name
}

// An engine is ready when both its ports are: a program that uses SOCKS5 was
// refused in the moment between them.
func TestAnEngineIsReadyWithAllItsPorts(t *testing.T) {
	withFakeEngines(t, fakeLink("192.0.2.17", "A"))
	http, socks := unusedPort(t), unusedPort(t)
	engine, err := startEngine("xray", proxySession("xray").Xray([]*link.Node{mustNode(t, fakeLink("192.0.2.17", "A"))}, http, socks), "ready-test")
	if err != nil {
		t.Fatal(err)
	}
	defer engine.stop()
	if err := engine.listening(t.Context(), 8*time.Second, http, socks); err != nil {
		t.Fatal(err)
	}
	c, err := net.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", socks))
	if err != nil {
		t.Fatal(err)
	}
	c.Close()
}

// withFakeEngines runs this binary as both engines and fills a tab with
// configurations. The system proxy is never touched.
func withFakeEngines(t *testing.T, raws ...string) {
	t.Helper()
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("VAIR_FAKE_ENGINE_RUN", "1")
	withProbeURL(t, "http://probe.invalid/generate_204")
	settingsMu.Lock()
	prev := appSettings
	appSettings.NoSystemProxy = true
	appSettings.HttpPort, appSettings.SocksPort = unusedPort(t), unusedPort(t)
	settingsMu.Unlock()
	state.mu.Lock()
	prevXray, prevSingbox, prevTab := state.xrayBin, state.singboxBin, state.activeTab
	state.xrayBin, state.singboxBin = self, self
	var entries []*ConfigEntry
	for i, raw := range raws {
		entries = append(entries, entryOf(EntryData{Index: i, Raw: raw, Name: fmt.Sprintf("row %d", i)}))
	}
	state.tabEntries["connect-t"] = entries
	state.mu.Unlock()
	t.Cleanup(func() {
		stopConnection("")
		state.mu.Lock()
		state.xrayBin, state.singboxBin, state.activeTab = prevXray, prevSingbox, prevTab
		delete(state.tabEntries, "connect-t")
		state.mu.Unlock()
		settingsMu.Lock()
		appSettings = prev
		settingsMu.Unlock()
		autoWant.Store(false)
	})
}

func plan(t *testing.T, mode ConnMode, rows ...int) *connPlan {
	t.Helper()
	p, why := tryPlan(mode, rows...)
	if why != "" {
		t.Fatal(why)
	}
	return p
}

func tryPlan(mode ConnMode, rows ...int) (*connPlan, string) {
	var entries []*ConfigEntry
	for _, i := range rows {
		e, _ := memEntry("connect-t", i)
		entries = append(entries, e)
	}
	return planConnection(entries, "connect-t", mode)
}

func connectNow(p *connPlan) bool {
	state.conn.actionMu.Lock()
	defer state.conn.actionMu.Unlock()
	return p.connect(userConnGen.Load())
}

func TestAConnectionComesUpAndIsWatched(t *testing.T) {
	withFakeEngines(t, fakeLink(fakeDies, "dies"))
	if !connectNow(plan(t, ModeProxy, 0)) {
		t.Fatalf("not connected: %s", state.conn.snap().ErrMsg)
	}
	cs := state.conn.snap()
	if cs.Status != ConnConnected || cs.Checking || cs.HTTPPort == 0 || cs.EntryName != "dies" {
		t.Errorf("state = %+v", cs)
	}
	if e := waitForStatus(t, ConnError, 8*time.Second); e.ErrMsg != "the engine stopped" || e.ConnTab != "connect-t" {
		t.Errorf("after the engine ended: %q on tab %q", e.ErrMsg, e.ConnTab)
	}
}

// The reason is the last thing an engine writes, and it used to be lost to the
// pipe being closed under its reader.
func TestAnEngineThatRefusesIsQuoted(t *testing.T) {
	withFakeEngines(t, fakeLink(fakeRefuses, "refuses"))
	for range 10 {
		if connectNow(plan(t, ModeProxy, 0)) {
			t.Fatal("connected on an engine that does not start")
		}
		cs := state.conn.snap()
		if cs.Status != ConnError || !strings.Contains(cs.ErrMsg, "line 40 of the reason") {
			t.Fatalf("%s: %q, want the engine's last line", cs.Status, cs.ErrMsg)
		}
		if cs.ConnTab != "connect-t" {
			t.Errorf("the error is on tab %q", cs.ConnTab)
		}
	}
}

// A click on a configuration that cannot be connected used to end the
// connection that was up, and only then find out.
func TestARefusedConfigurationLeavesTheConnectionAlone(t *testing.T) {
	withFakeEngines(t, fakeLink(fakeWorks, "works"), "vless://broken", fakeLink(fakeWorks, "b"), "wireguard://nothing")
	if _, why := tryPlan(ModeProxy, 1); why == "" {
		t.Fatal("a broken link was planned")
	}
	e, _ := memEntry("connect-t", 1)
	if why := refused(e, "connect-t", "broken"); why != "" || state.conn.snap().Status != ConnError {
		t.Errorf("nothing up: returned %q with %s on the bar, want it on the bar", why, state.conn.snap().Status)
	}
	if !connectNow(plan(t, ModeProxy, 0)) {
		t.Fatalf("not connected: %s", state.conn.snap().ErrMsg)
	}
	before := state.conn.snap().Session
	if why := refused(e, "connect-t", "broken"); why != "broken" {
		t.Errorf("a connection up: returned %q, want the reason", why)
	}
	if cs := state.conn.snap(); cs.Status != ConnConnected || cs.Session != before {
		t.Errorf("the connection did not stay: %s", cs.Status)
	}
}

// Three clicks used to be three connections, made one after another.
func TestTheNewestClickIsTheOneThatCounts(t *testing.T) {
	withFakeEngines(t, fakeLink(fakeHangs, "first"), fakeLink(fakeHangs, "second"), fakeLink(fakeWorks, "third"))
	start := time.Now()
	plan(t, ModeProxy, 0).connectByUser()
	time.Sleep(500 * time.Millisecond) // the first is waiting for its engine
	plan(t, ModeProxy, 1).connectByUser()
	plan(t, ModeProxy, 2).connectByUser()
	cs := waitForStatus(t, ConnConnected, 8*time.Second)
	if cs.EntryName != "third" {
		t.Errorf("connected to %q", cs.EntryName)
	}
	// Each hanging one alone would have taken its whole 12 seconds.
	if took := time.Since(start); took > 8*time.Second {
		t.Errorf("took %s", took)
	}
}

func TestADisconnectEndsTheAttemptUnderWay(t *testing.T) {
	withFakeEngines(t, fakeLink(fakeHangs, "hangs"))
	plan(t, ModeProxy, 0).connectByUser()
	waitForStatus(t, ConnConnecting, 3*time.Second)
	Disconnect()
	waitForStatus(t, ConnIdle, 4*time.Second)
}

func TestAnAttemptStopsWaitingWhenOvertaken(t *testing.T) {
	ctx, done := beginAttempt(userConnGen.Load())
	defer done()
	noteUserConnAction()
	if ctx.Err() == nil {
		t.Error("the attempt under way goes on")
	}
	late, done2 := beginAttempt(userConnGen.Load() - 1)
	defer done2()
	if late.Err() == nil {
		t.Error("an attempt already overtaken when it began goes on")
	}
	if pause(late, time.Minute) {
		t.Error("it waited")
	}
	if !pause(context.Background(), time.Millisecond) {
		t.Error("an ordinary pause was cut short")
	}
}

// A chain in TUN mode was remembered as its first server alone, so the next
// start brought back a connection straight to it.
func TestAChainIsRememberedWhole(t *testing.T) {
	withFakeEngines(t, fakeLink(fakeWorks, "entry"), fakeLink("192.0.2.14", "exit"))
	for _, mode := range []ConnMode{ModeProxy, ModeTUN} {
		if mode == ModeTUN && tunPreconditionError() != "" {
			continue
		}
		p := plan(t, mode, 0, 1)
		st := p.state(ConnConnected)
		if st.EntryName != "entry → exit" || len(st.Chain) != 2 || len(st.ChainRaws) != 2 {
			t.Errorf("%s: %+v", mode, st)
		}
	}
	p := plan(t, ModeProxy, 0, 1)
	p.mode = ModeTUN // the plan's own question is about rights
	session := state.conn.goesUp(p.state(ConnConnected), sessionParts{}, nil)
	p.holds(state.conn, session, sessionParts{}, "")
	settingsMu.RLock()
	raw, chain, mode := appSettings.LastConnectedRaw, appSettings.LastConnectedChain, appSettings.LastConnectedMode
	settingsMu.RUnlock()
	if raw != p.entries[1].Raw || len(chain) != 2 || mode != string(ModeTUN) {
		t.Errorf("remembered %q, chain of %d, %s", raw, len(chain), mode)
	}
}

func TestAChainOfBothEnginesIsTakenInTUN(t *testing.T) {
	if tunPreconditionError() != "" {
		t.Skip("no TUN here at all")
	}
	withFakeEngines(t,
		"vless://11111111-1111-1111-1111-111111111111@192.0.2.13:443?security=reality&pbk=Zm9vYmFyZm9vYmFyZm9vYmFyZm9vYmFyZm9vYmFyZm8&sni=example.com#x",
		"hysteria2://p@192.0.2.13:443?sni=example.com#h")
	p, why := tryPlan(ModeTUN, 1, 0)
	if why != "" || len(p.halves) != 2 || p.exit != nil || p.engineNames(true) != "xray + sing-box" {
		t.Errorf("h → x: %q, %+v", why, p)
	}
	// This one's last server has an engine of its own (connect_exit.go).
	p, why = tryPlan(ModeTUN, 0, 1)
	if why != "" || p.halves != nil || p.exit == nil || p.engineNames(true) != "xray + sing-box" {
		t.Errorf("x → h: %q, %+v", why, p)
	}
}

// AUTO's sweep does not run on over what the user has just asked for.
func TestASweepEndsWhenTheUserConnects(t *testing.T) {
	withFakeEngines(t, fakeLink(fakeHangs, "a"), fakeLink(fakeHangs, "b"))
	settingsMu.Lock()
	appSettings.AutoConnect = true
	settingsMu.Unlock()
	autoWant.Store(true)
	s := newAutoSupervisor()
	gen := userConnGen.Load()
	done := make(chan bool, 1)
	go func() {
		state.conn.actionMu.Lock()
		defer state.conn.actionMu.Unlock()
		done <- s.connectBest(autoRules{pool: []string{"connect-t"}, mode: ModeProxy}, gen, "", "", "test")
	}()
	waitForStatus(t, ConnConnecting, 3*time.Second)
	noteUserConnAction()
	select {
	case ok := <-done:
		if ok || len(s.pauses.until) != 0 {
			t.Errorf("returned %v with %d servers put aside", ok, len(s.pauses.until))
		}
	case <-time.After(3 * time.Second):
		t.Fatal("the sweep goes on")
	}
}
