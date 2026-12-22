package core

import (
	"testing"
	"time"
)

// recordConnections turns the panel's recording on for one test: it is off
// until the user turns it on.
func recordConnections(t *testing.T) {
	t.Helper()
	settingsMu.Lock()
	prev := appSettings.ConnTracking
	appSettings.ConnTracking = true
	settingsMu.Unlock()
	t.Cleanup(func() {
		settingsMu.Lock()
		appSettings.ConnTracking = prev
		settingsMu.Unlock()
	})
}

// Nothing is recorded until the user turns recording on: the list is the
// sites visited, with the program and the traffic, and is readable through the
// web interface. Once on, it runs for the whole session, not only while the
// panel is open.
func TestConnectionsAreRecordedOnlyOnceAskedTo(t *testing.T) {
	conns.Lock()
	conns.m = map[int64]*connEntry{}
	conns.Unlock()
	ClearConnectionTotals()
	defer ClearConnectionTotals()

	settingsMu.Lock()
	prev := appSettings.ConnTracking
	appSettings.ConnTracking = false
	settingsMu.Unlock()
	if e := connBegin("example.com:443", "chrome.exe", "proxy", "", true); e != nil {
		t.Fatal("a connection was recorded with recording off")
	}
	settingsMu.Lock()
	appSettings.ConnTracking = prev
	settingsMu.Unlock()

	recordConnections(t)
	e := connBegin("example.com:443", "chrome.exe", "proxy", "", true)
	if e == nil {
		t.Fatal("nothing was recorded with recording on")
	}
	e.Down.Add(2048)
	rows := LiveConnections()
	if len(rows) != 1 || rows[0].Dest != "example.com:443" || rows[0].Down != 2048 {
		t.Fatalf("rows = %+v", rows)
	}
	connEnd(e)
	if len(LiveConnections()) != 0 {
		t.Error("a finished connection stayed in the list")
	}
}

// Closing the panel used to throw away everything it had seen. The totals are
// what makes "since tracking began" possible, so they must survive it — and
// they must count what is still open, or a number would jump when a download
// finished.
func TestTotalsSurviveThePanelClosing(t *testing.T) {
	recordConnections(t)
	ClearConnectionTotals()
	conns.Lock()
	conns.m = map[int64]*connEntry{}
	conns.Unlock()
	defer ClearConnectionTotals()

	done := connBegin("youtube.com:443", "chrome.exe", "proxy", "", true)
	done.Down.Add(5 << 20)
	connEnd(done)

	live := connBegin("youtube.com:443", "chrome.exe", "proxy", "", true)
	live.Down.Add(1 << 20)

	totals := ConnectionTotals()
	if len(totals) != 1 {
		t.Fatalf("totals = %+v, want the two connections folded into one row", totals)
	}
	if totals[0].Count != 2 || totals[0].Down != 6<<20 {
		t.Errorf("row = %+v, want 2 connections and 6 MB (the open one included)", totals[0])
	}
	// The verdict travels with the pair, so the totals table can show it too.
	if totals[0].Via != "proxy" {
		t.Errorf("via = %q, want the verdict the connections carried", totals[0].Via)
	}

	// The panel closes: nothing changes, which is the point.
	after := ConnectionTotals()
	if len(after) != 1 || after[0].Down < 5<<20 {
		t.Errorf("after closing = %+v, want the finished traffic still counted", after)
	}
	// Clearing empties the history — the table, not just the store behind it.
	// A connection still open stays in "right now", and comes back here only
	// with what it carries after the clear.
	ClearConnectionTotals()
	if still := ConnectionTotals(); len(still) != 0 {
		t.Errorf("after clearing = %+v, want an empty table", still)
	}
	if len(LiveConnections()) != 1 {
		t.Error("the open connection left the live table at the clear")
	}
	live.Down.Add(2048)
	if still := ConnectionTotals(); len(still) != 1 || still[0].Down != 2048 {
		t.Errorf("after more traffic = %+v, want only what moved since the clear", still)
	}
	connEnd(live)
	if still := ConnectionTotals(); len(still) != 1 || still[0].Down != 2048 {
		t.Errorf("after it ended = %+v, want what it moved since the clear", still)
	}
	ClearConnectionTotals()
	if len(ConnectionTotals()) != 0 {
		t.Error("clear left something behind once nothing was open")
	}
}

// The column says which way a connection went, and in proxy mode that is the
// engine's decision, not ours: the relay only sees a connection arrive. Until
// the engine says, the row shows nothing rather than guessing "proxy" — a
// direct-routed connection labelled as tunnelled is the one mistake this column
// must not make.
func TestVerdictComesFromTheEngine(t *testing.T) {
	recordConnections(t)
	conns.Lock()
	conns.m = map[int64]*connEntry{}
	conns.Unlock()
	defer ClearConnectionTotals()

	e := connBegin("vk.com:443", "chrome.exe", "", "", true)
	if e == nil {
		t.Fatal("no row")
	}
	if got := LiveConnections()[0].Via; got != "" {
		t.Errorf("via = %q before the engine said anything", got)
	}
	noteEngineConnLine("xray", `accepted //vk.com:443 [http-in -> direct]`)
	if got := LiveConnections()[0].Via; got != "direct" {
		t.Errorf("via = %q, want direct", got)
	}
	// A verdict already recorded is not overwritten by a later line about
	// another connection to the same host.
	noteEngineConnLine("xray", `accepted //vk.com:443 [http-in -> proxy]`)
	if got := LiveConnections()[0].Via; got != "direct" {
		t.Errorf("via = %q, want the first verdict kept", got)
	}
	connEnd(e)
}

// In TUN mode the panel has nothing but the engine's log to read, and sing-box
// colours that log even into a pipe — the escape codes wrap the connection id,
// which is the field every line is keyed by. The colour was stripped inside the
// rule-counter branch, which the connections reader runs BEFORE, so it was
// handed the coloured line, found no id on it, and the panel stayed empty for
// the whole of TUN mode.
func TestColouredEngineLinesStillMakeRows(t *testing.T) {
	recordConnections(t)
	conns.Lock()
	conns.m = map[int64]*connEntry{}
	conns.Unlock()
	tunConns.Lock()
	tunConns.m = map[string]*connEntry{}
	tunConns.Unlock()
	defer ClearConnectionTotals()

	const id = "\x1b[38;5;148m3400311066\x1b[0m 0ms"
	noteEngineLine("singbox", "INFO ["+id+"] inbound/tun: inbound connection to vk.com:443")
	rows := LiveConnections()
	if len(rows) != 1 || rows[0].Dest != "vk.com:443" {
		t.Fatalf("rows = %+v, want one row for vk.com:443", rows)
	}
	noteEngineLine("singbox", "DEBUG ["+id+"] router: match[2] domain_suffix=vk.com => route(direct)")
	if got := LiveConnections()[0].Via; got != "direct" {
		t.Errorf("via = %q, want direct", got)
	}
	noteEngineLine("singbox", "INFO ["+id+" 30ms] inbound/tun: connection closed")
	if n := len(LiveConnections()); n != 0 {
		t.Errorf("%d rows left open after the engine closed the connection", n)
	}
}

// In hybrid TUN both watchers see the same connection: sing-box writes it in
// its log, then dials Vair's counting relay, which reads the same destination
// out of the SOCKS greeting. The panel used to show it twice — one row with the
// verdict and no bytes, one with the bytes and no verdict — and the program
// column of the second said "sing-box", because the client of that relay IS the
// engine.
//
// One row, carrying what each half knows.
func TestTheEngineRowAndTheRelayRowAreOneConnection(t *testing.T) {
	recordConnections(t)
	conns.Lock()
	conns.m = map[int64]*connEntry{}
	conns.Unlock()
	tunConns.Lock()
	tunConns.m = map[string]*connEntry{}
	tunConns.Unlock()
	ClearConnectionTotals()
	t.Cleanup(ClearConnectionTotals)

	// The engine, first: it opens the row and later says which way it went.
	const id = "77001"
	noteEngineLine("singbox", "INFO ["+id+" 0ms] inbound/tun: inbound connection to news.example:443")
	if rows := LiveConnections(); len(rows) != 1 || rows[0].Exact {
		t.Fatalf("rows after the engine line = %+v, want one row with no byte counts yet", rows)
	}

	// The relay, a moment later, on the same destination.
	adopted := adoptEngineRow("news.example:443")
	if adopted == nil {
		t.Fatal("the relay opened a second row instead of taking the engine's")
	}
	adopted.Up.Add(1500)
	adopted.Down.Add(9000)
	noteEngineLine("singbox", "DEBUG ["+id+" 12ms] router: match[3] domain_suffix=news.example => route(proxy)")

	rows := LiveConnections()
	if len(rows) != 1 {
		t.Fatalf("rows = %+v, want the one connection the user made", rows)
	}
	r := rows[0]
	if r.Dest != "news.example:443" || r.Via != "proxy" || r.Rule == "" {
		t.Errorf("row = %+v, want the engine's destination, verdict and rule", r)
	}
	if r.Up != 1500 || r.Down != 9000 || !r.Exact {
		t.Errorf("row = %+v, want the relay's byte counts, marked exact", r)
	}
	if r.Process != "" {
		t.Errorf("program = %q, want nothing rather than the engine's own name", r.Process)
	}

	// A second connection to the same host does not steal the row that is
	// already taken.
	if again := adoptEngineRow("news.example:443"); again != nil {
		t.Error("the same row was adopted twice — two connections would share one byte count")
	}

	// Both halves end. The bytes are counted into the session totals once.
	noteEngineLine("singbox", "INFO ["+id+" 30ms] inbound/tun: connection closed")
	connEnd(adopted)
	if n := len(LiveConnections()); n != 0 {
		t.Errorf("%d rows left open", n)
	}
	totals := ConnectionTotals()
	if len(totals) != 1 || totals[0].Up != 1500 || totals[0].Down != 9000 {
		t.Errorf("totals = %+v, want the connection counted once", totals)
	}
}

// The program column in TUN comes from the one line where sing-box names it,
// and that line comes before the connection's own. On Windows it also carries
// no user — the pattern that required one never matched there, so every TUN
// row on Windows had an empty program column.
func TestTunRowsNameTheProgram(t *testing.T) {
	recordConnections(t)
	conns.Lock()
	conns.m = map[int64]*connEntry{}
	conns.Unlock()
	tunConns.Lock()
	tunConns.m = map[string]*connEntry{}
	tunConns.procs = map[string]string{}
	tunConns.Unlock()
	defer ClearConnectionTotals()

	for _, c := range []struct{ id, proc, dest, want string }{
		// As sing-box 1.13 writes it on Windows.
		{"1476556602", `C:\Windows\System32\curl.exe`, "77.88.44.55:443", "curl.exe"},
		// And on Linux, with the user after the path.
		{"1515912719", `/usr/bin/curl, user: ubuntu`, "example.com:443", "curl"},
	} {
		noteEngineLine("singbox", "+0700 2026-09-26 23:46:32 INFO ["+c.id+" 0ms] router: found process path: "+c.proc)
		noteEngineLine("singbox", "+0700 2026-09-26 23:46:32 INFO ["+c.id+" 0ms] inbound/tun[tun-in]: inbound connection to "+c.dest)
		var got *ConnRow
		for _, r := range LiveConnections() {
			if r.Dest == c.dest {
				r := r
				got = &r
			}
		}
		if got == nil {
			t.Fatalf("%s: no row", c.dest)
		}
		if got.Process != c.want {
			t.Errorf("%s: program %q, want %q", c.dest, got.Process, c.want)
		}
	}
	// A process line with no id (sing-box writes one of those too) is ignored.
	noteEngineLine("singbox", `+0700 2026-09-26 23:46:32 INFO router: found process path: C:\Windows\System32\svchost.exe`)
	tunConns.Lock()
	n := len(tunConns.procs)
	tunConns.Unlock()
	if n != 0 {
		t.Errorf("%d programs left waiting for rows that were opened", n)
	}
}

// With FakeIP the engine's inbound line names a stand-in (198.18.x.x) and the
// outbound line the real destination: the row shows the real one, and joins
// the relay's row for the same connection if the relay opened one first.
func TestAFakeIPRowShowsTheRealDestination(t *testing.T) {
	recordConnections(t)
	conns.Lock()
	conns.m = map[int64]*connEntry{}
	conns.Unlock()
	defer func() {
		endTunConns()
		ClearConnectionTotals()
	}()

	// Every line the panel reads has to get past the cheap filter in front of
	// it; the outbound one did not, and the test that called the parser
	// directly passed while the panel went on showing stand-ins.
	for _, l := range []string{"inbound connection to 198.18.0.7:443", "outbound/socks[proxy]: outbound connection to ifconfig.me:443"} {
		if !engineLineOfInterest("singbox", []byte("INFO [1 0ms] "+l)) {
			t.Fatalf("filtered out before the panel sees it: %q", l)
		}
	}
	const id = "[2971006201 0ms] "
	noteEngineConnLine("singbox", "INFO "+id+"inbound/tun[tun-in]: inbound connection to 198.18.0.7:443")
	noteEngineConnLine("singbox", "INFO "+id+`router: found process path: C:\Program Files\Mozilla Firefox\firefox.exe`)
	// The relay got there first and opened its own row under the real name.
	relay := connBegin("ifconfig.me:443", "", "proxy", "", true)
	noteEngineConnLine("singbox", "INFO [2971006201 16ms] outbound/socks[proxy]: outbound connection to ifconfig.me:443")

	rows := LiveConnections()
	if len(rows) != 1 {
		t.Fatalf("rows = %+v, want the two halves joined into one", rows)
	}
	if rows[0].Dest != "ifconfig.me:443" || rows[0].Process != "firefox.exe" || !rows[0].Exact {
		t.Errorf("row = %+v, want the real destination, the program and the relay's byte counts", rows[0])
	}
	relay.Down.Add(100)
	noteEngineConnLine("singbox", "INFO [2971006201 900ms] inbound/tun[tun-in]: connection closed")
	if n := len(LiveConnections()); n != 0 {
		t.Errorf("%d rows left after the engine closed the connection", n)
	}
	if tot := ConnectionTotals(); len(tot) != 1 || tot[0].Count != 1 || tot[0].Process != "firefox.exe" {
		t.Errorf("totals = %+v, want one connection, counted once, under the program", tot)
	}

	// A real address in the inbound line is left alone.
	noteEngineConnLine("singbox", "INFO [77 0ms] inbound/tun[tun-in]: inbound connection to 93.184.216.34:443")
	noteEngineConnLine("singbox", "INFO [77 5ms] outbound/direct[direct]: outbound connection to 93.184.216.34:443")
	if rows := LiveConnections(); len(rows) != 1 || rows[0].Dest != "93.184.216.34:443" {
		t.Errorf("rows = %+v", rows)
	}
	// The session ends: the engine's rows end with it.
	endTunConns()
	if n := len(LiveConnections()); n != 0 {
		t.Errorf("%d engine rows outlived the session", n)
	}
}

// Recording turned on in the middle of a session cannot show what was already
// open — a connection is recorded when it opens — so the panel says to
// reconnect. Turned on before the session, or with no session, there is
// nothing missing and nothing to say.
func TestRecordingTurnedOnMidSessionSaysWhatItMissed(t *testing.T) {
	settingsMu.Lock()
	prevOn := appSettings.ConnTracking
	appSettings.ConnTracking = false
	settingsMu.Unlock()
	state.conn.mu.Lock()
	prevConn := state.conn.state
	state.conn.mu.Unlock()
	prevSince := recordingOnSince.Load()
	t.Cleanup(func() {
		settingsMu.Lock()
		appSettings.ConnTracking = prevOn
		settingsMu.Unlock()
		state.conn.mu.Lock()
		state.conn.state = prevConn
		state.conn.mu.Unlock()
		recordingOnSince.Store(prevSince)
	})
	session := func(started time.Time) {
		state.conn.mu.Lock()
		state.conn.state = ConnState{Status: ConnConnected, StartedAt: started, EntryIndex: -1}
		state.conn.mu.Unlock()
	}

	session(time.Now().Add(-time.Minute))
	SetConnectionTracking(true)
	if !ConnectionsMissedEarlier() {
		t.Error("turned on a minute into the session, and nothing said about the connections already open")
	}
	session(time.Now().Add(time.Second)) // reconnected
	if ConnectionsMissedEarlier() {
		t.Error("still asking to reconnect after a new session started")
	}
	SetConnectionTracking(false)
	session(time.Now().Add(-time.Minute))
	if ConnectionsMissedEarlier() {
		t.Error("recording is off: there is nothing it could have missed")
	}
}
