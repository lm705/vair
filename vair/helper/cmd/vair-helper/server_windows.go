package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"vair/helper/api"
	"vair/helper/dpirun"
	"vair/helper/validate"
	"vair/helper/wfp"
	"vair/helper/winsys"
	"vair/internal/osutil"
)

// The Windows service's request handling.
//
// The same contract as the Linux helper: one tunnel per machine, owned by the
// connection that started it; the owner gone — its process ended, its pipe
// closed, its lease run out — means the tunnel goes. What Windows adds is the
// block the app used to hold itself: the session block (the tunnel's, or the
// proxy kill-switch's), which a teardown hands to the next session for
// BlockHandoverSec, and the persistent block, which stays until someone with
// the right to says otherwise.
//
// Who has the right: the owner of the tunnel for the tunnel and its block;
// the account that put the persistent block up for that block; an elevated
// administrator for anything — the "take over" a shared machine needs. Every
// other client may look (status, block_status) and open the firewall rules,
// which name only this installation's programs.

// handoverGrace is how long a block handed over by a teardown waits for the
// next session. A variable for the tests.
var handoverGrace = time.Duration(api.BlockHandoverSec) * time.Second

// luidWait bounds the wait for a fresh tunnel's adapter to appear, which the
// block needs to name it.
var luidWait = 10 * time.Second

type session struct {
	c   *api.Conn
	nc  net.Conn
	who client
	mu  sync.Mutex // serialises writes: the encoder is not concurrency-safe

	greeted    bool
	protocol   int // what the hello agreed on (api.NegotiateProtocol)
	ruleSets   map[string]bool
	leaseUntil time.Time
	leaseMu    sync.Mutex
}

func (s *session) write(r *api.Response) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if d, ok := s.nc.(interface{ SetWriteDeadline(time.Time) error }); ok {
		d.SetWriteDeadline(time.Now().Add(writeTimeout)) //nolint:errcheck
		defer d.SetWriteDeadline(time.Time{})            //nolint:errcheck
	}
	s.c.WriteResponse(r) //nolint:errcheck
}

func (s *session) logf(l api.LogLine) { s.write(&api.Response{Log: &l}) }

func (s *session) renew(d time.Duration) {
	s.leaseMu.Lock()
	s.leaseUntil = time.Now().Add(d)
	s.leaseMu.Unlock()
}

func (s *session) leaseLeft() time.Duration {
	s.leaseMu.Lock()
	defer s.leaseMu.Unlock()
	return time.Until(s.leaseUntil)
}

type server struct {
	p   paths
	eng engine
	sys system

	// turns is taken before mu, by whoever starts, stops or blocks.
	turns turns
	// run counts the starts, under the tunnel's turn: the news of an engine
	// that died is about its own run and no later one.
	run int

	mu       sync.Mutex
	owner    *session // the connection whose tunnel runs; nil when none
	iface    string   // the running tunnel's adapter
	stack    string   // its TCP/IP stack: gvisor needs no inbound rule
	dns      string   // the DNS server its adapter has
	starting string   // the adapter of a tunnel being started
	openIPv6 func()   // ends the running tunnel's IPv6 block; nil when it has none

	// adapterMu is held while a start names its adapter and around each
	// hidden adapter's removal (removeHiddenAdapters). Taken before mu.
	adapterMu sync.Mutex
	// hiddenRun keeps removals of hidden adapters to one at a time.
	hiddenRun sync.Mutex

	// The session block: the tunnel's, or the proxy kill-switch's.
	block     func()             // takes it down; nil when none stands
	blockOf   *session           // the connection it belongs to; nil while handed over
	blockKept *osutil.AwakeTimer // the hand-over's deadline

	persist persisted // the persistent block's record, under the tunnel's turn

	// unsafeDir is why the engines are not run: someone other than the
	// administrators can change them or their folder. "" when they are safe.
	unsafeDir string

	// The DPI-bypass engine (protocol 6). One winws2 per machine, like the
	// tunnel, owned by the connection that started it.
	dpi      dpiRunner
	bundles  *dpirun.Store
	dpiOwner *session
	// tcpts holds the machine's TCP timestamps on while a preset that fools
	// with them runs (see dpi_tcpts.go).
	tcpts *dpirun.TCPTimestamps
}

func newServer(p paths, eng engine, sys system) *server {
	return &server{p: p, eng: eng, sys: sys, persist: loadPersisted(p.statePath),
		dpi: &dpirun.WinwsEngine{Path: p.winws2}, bundles: dpirun.NewStore(p.zapretDir, version),
		tcpts: dpirun.NewTCPTimestamps(p.zapretDir)}
}

// startup clears what a service that never got to stop left behind: an engine
// still running from this installation, the adapters, the engine's inbound
// rule. Its session block is kept for the next session (adoptBlock), and the
// persistent block is left exactly as it is — that is the point of it.
func (srv *server) startup() {
	srv.sys.forgetNames()
	srv.adoptBlock()
	srv.sys.ghostSweep([]string{srv.p.engine, srv.p.winws2})
	go srv.removeHiddenAdapters()
	srv.sys.removeEngineRule(srv.p.engine)
	srv.bundles.Load()
	// Timestamps an earlier run turned on for a preset and never turned off.
	srv.tcpts.Recover()
	if srv.persist.Persistent {
		if present, known := srv.sys.persistentPresent(); known && !present {
			log.Print("the persistent block is on record but not in place — something removed it; dropping the record")
			srv.persist = persisted{}
			savePersisted(srv.p.statePath, srv.persist)
		}
	}
}

// adoptBlock takes over the session block of a service that died with a session
// up. It stands on for the grace a block kept by a teardown has: the program
// comes back within it, or the block comes down.
func (srv *server) adoptBlock() {
	down, err := srv.sys.leftSessionBlock()
	if err != nil {
		log.Printf("looking for a block left standing: %v", err)
	}
	if down == nil {
		return
	}
	srv.mu.Lock()
	srv.block = down
	srv.mu.Unlock()
	srv.keepBlock()
	log.Printf("the service ended with a session block up: it stands for %s more", handoverGrace)
}

// removeHiddenAdapters clears the records of the adapters killed engines left
// (see winsys.RemoveHidden). In the background: a few hundred of them take
// seconds, and the service has to report itself running long before that. A
// start that comes meanwhile names its adapter under adapterMu, and the
// removal skips that name.
func (srv *server) removeHiddenAdapters() {
	if !srv.hiddenRun.TryLock() {
		return // one is running; it, or the next teardown's, takes the rest
	}
	defer srv.hiddenRun.Unlock()
	r := srv.sys.removeHidden(winsys.Guard{Lock: &srv.adapterMu, InUse: srv.adapterInUse})
	if r.Removed > 0 || r.Err != nil {
		log.Printf("hidden TUN adapters: %d removed, %d left (last error: %v)", r.Removed, r.Left, r.Err)
	}
}

// adapterInUse says whether name is the adapter of the running tunnel or of
// one being started.
func (srv *server) adapterInUse(name string) bool {
	srv.mu.Lock()
	defer srv.mu.Unlock()
	return (srv.iface != "" && strings.EqualFold(name, srv.iface)) ||
		(srv.starting != "" && strings.EqualFold(name, srv.starting))
}

// shutdown is the service stopping, or Windows going down: the tunnel and the
// session block go; the persistent block stays.
func (srv *server) shutdown() {
	srv.turns.close(closeWait)
	srv.stopTunnel()
	srv.dropBlock()
	srv.sys.releaseNames(0)
	srv.stopDPIEngine()
}

func (srv *server) serve(nc net.Conn, who client) {
	s := &session{c: api.NewConn(nc), nc: nc, who: who}
	log.Printf("client connected (%s)", who)
	defer func() {
		nc.Close()
		srv.leaveTunnel(s)
		srv.leaveDPI(s)
		log.Printf("client gone (%s)", who)
	}()

	for {
		req, err := s.c.ReadRequest()
		if err != nil {
			if !errors.Is(err, io.EOF) {
				log.Printf("read from %s: %v", who, err)
			}
			return
		}
		if req.ID == 0 {
			s.write(&api.Response{Error: "request id must be non-zero"})
			continue
		}
		if !s.greeted && req.Op != api.OpHello {
			s.write(&api.Response{ID: req.ID, Error: "hello must be the first request"})
			return
		}
		srv.handle(s, req)
	}
}

// leaveTunnel is what the end of a connection does to the tunnel and the block
// that were its own.
func (srv *server) leaveTunnel(s *session) {
	srv.turns.tunnel.Lock()
	defer srv.turns.tunnel.Unlock()
	srv.mu.Lock()
	owned := srv.owner == s
	blockMine := srv.blockOf == s
	srv.mu.Unlock()
	if owned {
		// THE teardown rule: a tunnel goes with the connection that owns it.
		// An app that crashed or was killed does not get to leave one behind.
		log.Printf("owner disconnected (%s): tearing the tunnel down", s.who)
		srv.stopTunnel()
	}
	if owned || blockMine {
		// The block is handed over rather than dropped: an app that crashed
		// comes back within the grace, and until then nothing leaves outside
		// the tunnel it was protecting.
		srv.keepBlock()
	}
	srv.mu.Lock()
	running := srv.owner != nil
	srv.mu.Unlock()
	if !running {
		for name := range s.ruleSets {
			os.Remove(filepath.Join(srv.p.ruleSetDir, name)) //nolint:errcheck
		}
	}
}

// leaveDPI stops the DPI engine with the connection that started it, as the
// tunnel goes with its own; a crashed app does not leave winws2 running.
func (srv *server) leaveDPI(s *session) {
	srv.turns.dpi.Lock()
	defer srv.turns.dpi.Unlock()
	srv.mu.Lock()
	mine := srv.dpiOwner == s
	srv.mu.Unlock()
	if mine {
		log.Printf("DPI owner disconnected (%s): stopping the DPI engine", s.who)
		srv.stopDPIEngine()
	}
}

func (srv *server) handle(s *session, req *api.Request) {
	fail := func(err error) { s.write(&api.Response{ID: req.ID, Error: err.Error()}) }
	if err := api.RefuseOp(req.Op, s.protocol); err != nil {
		fail(err)
		return
	}
	// Held over the answer too: what a change leads to — an engine that dies at
	// once — is told after it.
	if turn := srv.turns.of(req.Op); turn != nil {
		turn.Lock()
		defer turn.Unlock()
	}
	switch req.Op {
	case api.OpHello:
		s.greeted = true
		// In the app's own protocol when this helper still speaks it: an older
		// Vair run after a newer one installed the service (api.MinProtocolVersion).
		s.protocol = api.NegotiateProtocol(req.Protocol)
		s.write(&api.Response{ID: req.ID, OK: true, Protocol: s.protocol, Version: version})

	case api.OpStatus:
		st := srv.eng.status()
		if left := s.leaseLeft(); left > 0 {
			st.LeaseExpiresInSec = int(left.Seconds())
		}
		srv.mu.Lock()
		st.Mine = srv.owner != nil && srv.owner == s
		if srv.owner != nil && srv.owner != s {
			st.Owner = srv.owner.who.user
		}
		srv.mu.Unlock()
		s.write(&api.Response{ID: req.ID, OK: true, Status: &st, Block: srv.blockState(false)})

	case api.OpBlockStatus:
		s.write(&api.Response{ID: req.ID, OK: true, Block: srv.blockState(true)})

	case api.OpPing:
		s.renew(leaseDuration(req.LeaseSec))
		s.write(&api.Response{ID: req.ID, OK: true})

	case api.OpPutRuleSet:
		path, err := srv.putRuleSet(s, req)
		if err != nil {
			fail(err)
			return
		}
		s.write(&api.Response{ID: req.ID, OK: true, Path: path})

	case api.OpStartTUN:
		missing, err := srv.startTUN(s, req)
		if err != nil {
			fail(err)
			return
		}
		st := srv.eng.status()
		st.Mine, st.BlockError, st.IPv6Error = true, missing.BlockError, missing.IPv6Error
		s.write(&api.Response{ID: req.ID, OK: true, Status: &st})

	case api.OpStop:
		if err := srv.stop(s, req); err != nil {
			fail(err)
			return
		}
		s.write(&api.Response{ID: req.ID, OK: true})

	case api.OpKillSwitch:
		if err := srv.killSwitch(s, req); err != nil {
			fail(err)
			return
		}
		s.write(&api.Response{ID: req.ID, OK: true})

	case api.OpSessionBlock:
		if err := srv.sessionBlock(s, req); err != nil {
			fail(err)
			return
		}
		s.write(&api.Response{ID: req.ID, OK: true, Block: srv.blockState(false)})

	case api.OpPersistentBlock:
		if err := srv.persistentBlock(s, req); err != nil {
			fail(err)
			return
		}
		s.write(&api.Response{ID: req.ID, OK: true, Block: srv.blockState(false)})

	case api.OpFirewall:
		if err := srv.firewall(s, req); err != nil {
			fail(err)
			return
		}
		s.write(&api.Response{ID: req.ID, OK: true})

	case api.OpPutDPIBundle:
		if err := srv.putDPIBundle(s, req); err != nil {
			fail(err)
			return
		}
		s.write(&api.Response{ID: req.ID, OK: true, DPI: srv.dpiStatus()})

	case api.OpDPIStart:
		if err := srv.startDPI(s, req); err != nil {
			fail(err)
			return
		}
		s.write(&api.Response{ID: req.ID, OK: true, DPI: srv.dpiStatus()})

	case api.OpDPIStop:
		if err := srv.stopDPI(s); err != nil {
			fail(err)
			return
		}
		s.write(&api.Response{ID: req.ID, OK: true, DPI: srv.dpiStatus()})

	case api.OpDPIStatus:
		s.write(&api.Response{ID: req.ID, OK: true, DPI: srv.dpiStatus()})

	case api.OpDPIManifest:
		s.write(&api.Response{ID: req.ID, OK: true, DPIManifest: srv.dpiManifest().ForProtocol(s.protocol)})

	case api.OpDPILists:
		lists, err := srv.bundles.ServiceLists(req.Services)
		if err != nil {
			fail(err)
			return
		}
		s.write(&api.Response{ID: req.ID, OK: true, DPILists: lists})

	case api.OpDPIVPNTargets:
		if err := srv.updateDPIVPNTargets(s, req); err != nil {
			fail(err)
			return
		}
		s.write(&api.Response{ID: req.ID, OK: true, DPI: srv.dpiStatus()})

	case api.OpDiagnostics:
		s.write(&api.Response{ID: req.ID, OK: true, Diagnostics: srv.diagnostics(s)})

	default:
		fail(fmt.Errorf("unknown op %q", req.Op))
	}
}

// mayDrive says whether s may start, stop or change the tunnel: nobody holds
// it, the same user in the same logon session holds it (the app keeps more
// than one connection), or s is an elevated administrator.
func (srv *server) mayDrive(s *session) (bool, string) {
	srv.mu.Lock()
	defer srv.mu.Unlock()
	if srv.owner == nil || sameSeat(srv.owner, s) || s.who.admin {
		return true, ""
	}
	return false, srv.owner.who.user
}

// sameSeat: the same account in the same logon session — the same person at
// the same desktop, whichever connection of theirs it is.
func sameSeat(a, b *session) bool {
	return a == b || a.who.sid != "" && a.who.sid == b.who.sid && a.who.sessionID == b.who.sessionID
}

func (srv *server) putRuleSet(s *session, req *api.Request) (string, error) {
	if ok, holder := srv.mayDrive(s); !ok {
		return "", fmt.Errorf("the tunnel belongs to %s's session", holder)
	}
	if !ruleSetName.MatchString(req.Name) {
		return "", fmt.Errorf("%q is not an acceptable rule-set name", req.Name)
	}
	if len(req.Data) == 0 {
		return "", errors.New("rule-set is empty")
	}
	if len(req.Data) > api.MaxRuleSetBytes {
		return "", fmt.Errorf("rule-set is %d bytes, over the %d limit", len(req.Data), api.MaxRuleSetBytes)
	}
	if _, replacing := s.ruleSets[req.Name]; len(s.ruleSets) >= api.MaxRuleSets && !replacing {
		return "", fmt.Errorf("no more than %d rule-sets per session", api.MaxRuleSets)
	}
	path := filepath.Join(srv.p.ruleSetDir, req.Name)
	if err := os.WriteFile(path, req.Data, 0o600); err != nil {
		return "", fmt.Errorf("write rule-set: %w", err)
	}
	if s.ruleSets == nil {
		s.ruleSets = make(map[string]bool)
	}
	s.ruleSets[req.Name] = true
	return path, nil
}

// startTUN is start_tun. missing says which of the blocks asked for are not up with
// the tunnel, in the fields of api.Status that are for it.
func (srv *server) startTUN(s *session, req *api.Request) (missing api.Status, err error) {
	if len(req.Config) == 0 {
		return missing, errors.New("start_tun needs a config")
	}
	if srv.unsafeDir != "" {
		return missing, errors.New(srv.unsafeDir)
	}
	opt := validate.Options{Windows: true, AllowedPathPrefixes: []string{srv.p.ruleSetDir}}
	// cfg from here on, never req.Config: only cfg is what was checked.
	cfg, err := validate.Config(req.Config, opt)
	if err != nil {
		log.Printf("rejected config from %s: %v", s.who, err)
		return missing, fmt.Errorf("config rejected: %w", err)
	}

	srv.mu.Lock()
	prev := srv.owner
	other := prev != nil && !sameSeat(prev, s)
	srv.mu.Unlock()
	if other && !s.who.admin {
		return missing, fmt.Errorf("the tunnel belongs to %s's session", prev.who.user)
	}
	if other {
		log.Printf("%s takes the tunnel over from %s", s.who, prev.who)
		prev.write(&api.Response{Log: &api.LogLine{Src: "helper", Lvl: "warn",
			Text: "an administrator took the tunnel over"}})
		prev.write(&api.Response{Status: &api.Status{Running: false}})
	}
	// The same owner asking again is a switch: the old engine goes, its block
	// stands until the new one replaces it — two blocks for a moment is traffic
	// stopped, a gap between them is not.
	srv.stopTunnel()

	iface, stack, dns := ifaceFromConfig(cfg), stackFromConfig(cfg), dnsFromConfig(cfg)
	// Named under adapterMu: a hidden adapter's removal either finished
	// before this or sees the name taken (the name is the device's GUID too,
	// so a removal now would take the record this start brings back).
	srv.adapterMu.Lock()
	srv.mu.Lock()
	srv.starting = iface
	srv.mu.Unlock()
	srv.adapterMu.Unlock()
	defer func() {
		srv.mu.Lock()
		srv.starting = ""
		srv.mu.Unlock()
	}()
	// With the kill-switch, the block goes up before the engine, not after it.
	// The tunnel's block names the adapter, which exists only once the engine
	// runs — and by then the engine has reached the server and the routes have
	// changed: a capture showed connections opened before the connect sending
	// through the physical adapter for about two seconds after the first packet
	// to the server. So first a block with no tunnel to let through (the
	// engines and the program, loopback, DHCP and, unless blocked, the local
	// network), replaced by the tunnel's in one step once the adapter is there.
	// Windows authorises a flow it has already let through again when the
	// filters change, so a connection opened before is held from its next
	// packet on.
	srv.run++
	run := srv.run
	hadBlock := srv.hasBlock()
	startBlock := false
	if req.KillSwitch {
		o := wfp.BlockOptions{Starting: true, Apps: srv.p.blockApps(), LAN: req.AllowLAN, V6Around: req.IPv6Around}
		// Ahead of the block, or a name asked in between is lost to it.
		srv.holdNames(dns)
		if err := srv.setBlock(s, o); err != nil {
			if !hadBlock {
				srv.sys.releaseNames(0)
			}
			log.Printf("block before the engine for %s: %v", iface, err)
			s.logf(api.LogLine{Src: "helper", Lvl: "warn",
				Text: "kill-switch: the block could not be put up before the engine starts — " + err.Error() + ". It goes up with the tunnel"})
		} else {
			startBlock = true
		}
	}
	// What a failed start leaves: a block that stood before it (a switch, an
	// AUTO candidate) stays for its grace, as the teardown left it; one this
	// start put up comes down, as there was none.
	undoStartBlock := func() {
		if hadBlock {
			srv.keepBlock()
		} else if startBlock {
			srv.dropBlock()
		}
	}
	err = srv.eng.start(cfg, iface, s.logf, func() { srv.engineDied(s, run) })
	if err != nil {
		// A block standing for this start stays for its grace: AUTO goes from
		// candidate to candidate, and a failed one must not let traffic out
		// before the next.
		undoStartBlock()
		return missing, err
	}

	if stack != "gvisor" {
		if err := srv.sys.engineRule(srv.p.engine, iface); err != nil {
			s.logf(api.LogLine{Src: "helper", Lvl: "warn", Text: "the engine's inbound rule could not be opened: " + err.Error()})
		}
	}

	srv.mu.Lock()
	srv.owner, srv.iface, srv.stack, srv.dns = s, iface, stack, dns
	srv.mu.Unlock()

	if req.BlockIPv6 {
		if err := srv.blockIPv6(iface, req.ServerIPs); err != nil {
			log.Printf("IPv6 block for %s: %v", iface, err)
			missing.IPv6Error = err.Error()
			s.logf(api.LogLine{Src: "helper", Lvl: "error",
				Text: "IPv6 could not be blocked outside the tunnel — " + err.Error() + ". Programs that bind to the physical adapter can use it"})
		}
	}
	if req.KillSwitch {
		// Never fatal, as in the app: the connection stays, and the app tells
		// the user what it lacks.
		if err := srv.tunnelBlock(s, iface, req.AllowLAN, req.IPv6Around); err != nil {
			log.Printf("tunnel block for %s: %v", iface, err)
			missing.BlockError = err.Error()
			s.logf(api.LogLine{Src: "helper", Lvl: "error",
				Text: "kill-switch: the tunnel's block could not be put up — " + err.Error()})
			// The block from before the engine, or the last tunnel's, lets
			// this one through no more than anything else: left standing, it
			// would stop the tunnel it was meant to protect. With no adapter
			// there is no tunnel yet, and it goes the way a failed start's would.
			if !errors.Is(err, errNoAdapter) {
				srv.dropBlock()
			} else if startBlock {
				undoStartBlock()
			}
		}
		srv.sys.releaseNames(namesHeldPast)
	} else {
		srv.dropBlock()
	}

	// The rule and the block take seconds, and the engine may not have lasted
	// them. Answered as a start that failed, not as a tunnel.
	if !srv.eng.running() {
		srv.stopTunnel()
		if hadBlock {
			srv.keepBlock()
		} else {
			srv.dropBlock()
		}
		return missing, errors.New("sing-box stopped right after it started")
	}

	lease := leaseDuration(req.LeaseSec)
	s.renew(lease)
	go srv.watchLease(s, lease)
	return missing, nil
}

// engineDied is the engine of s's start number run ending without being asked
// to. The owner is told in a form it can act on, and the block handed over: a
// reconnect within the grace keeps traffic in, none lets it go. In its turn, and
// only when that tunnel is still the one there is: a stop or a start that came
// first has cleared up after the engine already.
func (srv *server) engineDied(s *session, run int) {
	srv.turns.tunnel.Lock()
	defer srv.turns.tunnel.Unlock()
	srv.mu.Lock()
	current := srv.owner == s && srv.run == run
	srv.mu.Unlock()
	if !current {
		return
	}
	s.write(&api.Response{Status: &api.Status{Running: false}})
	srv.stopTunnel()
	srv.keepBlock()
}

// stopTunnel ends the engine and clears up after it — after one that has ended
// by itself as well, when nobody has yet.
func (srv *server) stopTunnel() {
	srv.mu.Lock()
	had, stack, openIPv6 := srv.owner != nil, srv.stack, srv.openIPv6
	srv.owner, srv.iface, srv.stack, srv.dns, srv.openIPv6 = nil, "", "", "", nil
	srv.mu.Unlock()
	if !had && !srv.eng.running() {
		return
	}
	srv.eng.stop()
	if openIPv6 != nil {
		openIPv6()
	}
	srv.afterEngine(stack)
}

// afterEngine removes what an engine leaves: its inbound rule, and — since a
// crash leaves the adapter registered and a fresh connect then fails on the
// name — the adapters. Synchronous, so a start that follows cannot race it.
func (srv *server) afterEngine(stack string) {
	if stack != "gvisor" {
		srv.sys.removeEngineRule(srv.p.engine)
	}
	srv.sys.sweepAdapters("")
	// Every session leaves its adapter's record behind, a clean stop as much
	// as a crash: wintun's device goes with its handle, the record stays.
	// A moment later, for the device to be gone.
	go func() {
		time.Sleep(hiddenAfterTeardown)
		srv.removeHiddenAdapters()
	}()
}

// hiddenAfterTeardown is how long after a teardown its adapter's record is
// looked for.
var hiddenAfterTeardown = 2 * time.Second

func (srv *server) stop(s *session, req *api.Request) error {
	if ok, holder := srv.mayDrive(s); !ok {
		return fmt.Errorf("the tunnel belongs to %s's session", holder)
	}
	if req.KeepBlock && req.TunnelFollows && srv.hasBlock() {
		srv.mu.Lock()
		dns := srv.dns
		srv.mu.Unlock()
		srv.holdNames(dns)
	}
	srv.stopTunnel()
	if req.KeepBlock {
		srv.keepBlock()
	} else {
		srv.dropBlock()
	}
	return nil
}

// namesHeldPast is how long name lookups stay held once the adapter is there: it
// gets its DNS server a moment later.
const namesHeldPast = 3 * time.Second

// holdNames sends name lookups to server, the tunnel's own, while a block stands
// and the adapter does not (winsys.HoldNames). It goes with the block at the
// latest.
func (srv *server) holdNames(server string) {
	if server == "" {
		return
	}
	if err := srv.sys.holdNames(server); err != nil {
		log.Printf("names asked before the tunnel is there will fail: %v", err)
	}
}

// killSwitch is kill_switch: the block put up or taken down for the running
// tunnel, mid-session. Taking a block down with no tunnel running is how a
// disconnect ends one kept for a successor that is not coming.
func (srv *server) killSwitch(s *session, req *api.Request) error {
	if ok, holder := srv.mayDrive(s); !ok {
		return fmt.Errorf("the tunnel belongs to %s's session", holder)
	}
	if !req.KillSwitch {
		srv.dropBlock()
		return nil
	}
	srv.mu.Lock()
	iface, owned := srv.iface, srv.owner != nil && sameSeat(srv.owner, s)
	srv.mu.Unlock()
	if !owned || !srv.eng.running() {
		return errors.New("no tunnel of this connection to protect")
	}
	return srv.tunnelBlock(s, iface, req.AllowLAN, req.IPv6Around)
}

// sessionBlock is the proxy kill-switch's block: no tunnel to let through.
func (srv *server) sessionBlock(s *session, req *api.Request) error {
	if ok, holder := srv.mayDrive(s); !ok {
		return fmt.Errorf("the tunnel belongs to %s's session", holder)
	}
	if !req.Enable {
		srv.mu.Lock()
		theirs := srv.blockOf != nil && !sameSeat(srv.blockOf, s)
		srv.mu.Unlock()
		if theirs && !s.who.admin {
			return errors.New("the block belongs to another connection")
		}
		if req.KeepBlock {
			srv.keepBlock()
		} else {
			srv.dropBlock()
		}
		return nil
	}
	o := wfp.BlockOptions{Apps: srv.p.blockApps(), LAN: req.AllowLAN}
	srv.sys.releaseNames(0) // no tunnel is coming
	return srv.setBlock(s, o)
}

func (srv *server) tunnelBlock(s *session, iface string, lan, v6Around bool) error {
	luid, err := srv.waitLUID(iface)
	if err != nil {
		return err
	}
	o := wfp.BlockOptions{Tunnel: luid, Apps: srv.p.blockApps(), LAN: lan, V6Around: v6Around}
	return srv.setBlock(s, o)
}

// blockIPv6 keeps IPv6 from leaving around the tunnel on iface until it is
// stopped (wfp's ipv6Policy). Apart from the kill-switch's block: no setting of
// that one lets IPv6 out, and it is not one the user is shown or can release.
func (srv *server) blockIPv6(iface string, servers []string) error {
	luid, err := srv.waitLUID(iface)
	if err != nil {
		return err
	}
	o := wfp.BlockOptions{Tunnel: luid, Apps: srv.p.blockApps(), OnlyIPv6: true}
	for _, s := range servers[:min(len(servers), api.MaxServerIPs)] {
		if a, err := netip.ParseAddr(s); err == nil {
			o.Servers = append(o.Servers, a)
		}
	}
	end, err := srv.sys.openIPv6Block(o)
	if err != nil {
		return err
	}
	srv.mu.Lock()
	stopped := srv.iface != iface // the engine died meanwhile
	if !stopped {
		srv.openIPv6 = end
	}
	srv.mu.Unlock()
	if stopped {
		end()
	}
	return nil
}

// waitLUID finds the tunnel's adapter, which the engine creates a moment after
// it starts.
func (srv *server) waitLUID(iface string) (uint64, error) {
	deadline := time.Now().Add(luidWait)
	for {
		luid, err := srv.sys.luid(iface)
		if err == nil {
			return luid, nil
		}
		if time.Now().After(deadline) {
			return 0, fmt.Errorf("%w: %w", errNoAdapter, err)
		}
		time.Sleep(200 * time.Millisecond)
	}
}

var errNoAdapter = errors.New("Windows has not made the tunnel's adapter")

// setBlock replaces the session block with one built from o, belonging to s.
// The new one is up before the old one comes down.
func (srv *server) setBlock(s *session, o wfp.BlockOptions) error {
	closeFn, err := srv.sys.openSessionBlock(o)
	if err != nil {
		return err
	}
	srv.mu.Lock()
	prev := srv.block
	srv.block, srv.blockOf = closeFn, s
	if srv.blockKept != nil {
		srv.blockKept.Stop()
		srv.blockKept = nil
	}
	srv.mu.Unlock()
	if prev != nil {
		prev()
	}
	return nil
}

// hasBlock reports whether a session block stands, its own session's or one
// kept for the next.
func (srv *server) hasBlock() bool {
	srv.mu.Lock()
	defer srv.mu.Unlock()
	return srv.block != nil
}

// dropBlock takes the session block down now.
func (srv *server) dropBlock() {
	srv.mu.Lock()
	c := srv.block
	srv.block, srv.blockOf = nil, nil
	if srv.blockKept != nil {
		srv.blockKept.Stop()
		srv.blockKept = nil
	}
	srv.mu.Unlock()
	srv.sys.releaseNames(0)
	if c != nil {
		c()
	}
}

// keepBlock hands the session block over: it stands for handoverGrace, for the
// next session to take over, and comes down if none has. Every hand-over
// renews the grace, so a string of candidates keeps it up for as long as they
// keep coming. Only time the machine was running counts: after a sleep the app
// needs all of it.
func (srv *server) keepBlock() {
	srv.mu.Lock()
	defer srv.mu.Unlock()
	if srv.block == nil {
		return
	}
	srv.blockOf = nil
	if srv.blockKept != nil {
		srv.blockKept.Stop()
	}
	var t *osutil.AwakeTimer
	t = osutil.AfterAwake(handoverGrace, func() {
		// A start under way takes the block over or keeps it on; let it.
		srv.turns.tunnel.Lock()
		defer srv.turns.tunnel.Unlock()
		srv.mu.Lock()
		var c func()
		if srv.blockKept == t {
			c = srv.block
			srv.block, srv.blockKept = nil, nil
		}
		srv.mu.Unlock()
		if c != nil {
			srv.sys.releaseNames(0)
			c()
			log.Printf("no session came back within %s: the session block is down", handoverGrace)
		}
	})
	srv.blockKept = t
}

// persistentBlock puts the block that outlives everything up, or takes every
// block of that kind down — ours, and a Windows Firewall one of a build before
// 2.7.0.
func (srv *server) persistentBlock(s *session, req *api.Request) error {
	if req.Enable {
		if ok, holder := srv.mayDrive(s); !ok {
			return fmt.Errorf("the tunnel belongs to %s's session", holder)
		}
		srv.mu.Lock()
		iface := ""
		if srv.owner != nil {
			iface = srv.iface
		}
		srv.mu.Unlock()
		o := wfp.BlockOptions{Apps: srv.p.blockApps(), LAN: req.AllowLAN}
		if iface != "" {
			luid, err := srv.waitLUID(iface)
			if err != nil {
				return err
			}
			o.Tunnel = luid
		}
		if err := srv.sys.installPersistent(o); err != nil {
			return fmt.Errorf("the block could not be put in place: %w", err)
		}
		// A Windows Firewall block from an earlier build comes down only now
		// that this one stands: never a moment with neither.
		if srv.sys.legacyPresent() {
			if err := srv.sys.releaseLegacy(); err != nil {
				log.Printf("the old firewall block would not come down: %v", err)
			}
		}
		since := time.Now()
		if srv.persist.Persistent && !srv.persist.Since.IsZero() {
			since = srv.persist.Since
		}
		srv.persist = persisted{Persistent: true, OwnerSID: s.who.sid, Owner: s.who.user, LAN: req.AllowLAN, Since: since}
		savePersisted(srv.p.statePath, srv.persist)
		log.Printf("persistent block up for %s (tunnel %q)", s.who.user, iface)
		return nil
	}

	if sid := srv.persist.OwnerSID; srv.persist.Persistent && sid != "" && sid != s.who.sid && !s.who.admin {
		return fmt.Errorf("the block was put up by %s; only that account or an administrator can take it down", srv.persist.Owner)
	}
	if err := srv.sys.removePersistent(); err != nil {
		return fmt.Errorf("the block could not be taken down: %w", err)
	}
	if srv.sys.legacyPresent() {
		if err := srv.sys.releaseLegacy(); err != nil {
			return fmt.Errorf("the firewall could not be put back: %w", err)
		}
	}
	srv.persist = persisted{}
	savePersisted(srv.p.statePath, srv.persist)
	log.Printf("persistent block taken down by %s", s.who.user)
	return nil
}

// firewall opens or closes the rules for the web interface and the LAN-shared
// proxy. The client says ports; the rules name this installation's programs.
func (srv *server) firewall(s *session, req *api.Request) error {
	if ok, holder := srv.mayDrive(s); !ok {
		return fmt.Errorf("the tunnel belongs to %s's session", holder)
	}
	for _, p := range []int{req.RemotePort, req.LANHTTPPort, req.LANSocksPort} {
		if p != 0 && (p < 1024 || p > 65535) {
			return fmt.Errorf("port %d is outside 1024–65535", p)
		}
	}
	if req.RemotePort > 0 {
		srv.sys.remoteRule(req.RemotePort, srv.p.app)
	} else {
		srv.sys.removeRemoteRule()
	}
	if req.LANHTTPPort > 0 && req.LANSocksPort > 0 {
		srv.sys.lanRule(req.LANHTTPPort, req.LANSocksPort, srv.p.engine, srv.p.app)
	} else {
		srv.sys.removeLANRule()
	}
	return nil
}

// blockState says which blocks stand. withLegacy also asks Windows Firewall,
// which takes a PowerShell launch — only block_status pays for it.
func (srv *server) blockState(withLegacy bool) *api.BlockState {
	present, known := srv.sys.persistentPresent()
	srv.mu.Lock()
	session := srv.block != nil
	srv.mu.Unlock()
	bs := &api.BlockState{Persistent: present, Known: known, Session: session}
	if withLegacy {
		bs.Legacy = srv.sys.legacyPresent()
	}
	return bs
}

// watchLease tears the tunnel down when the pings stop: an app still connected
// but wedged holds its pipe open for ever.
func (srv *server) watchLease(s *session, lease time.Duration) {
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	clock := awayClock{last: time.Now()}
	for range tick.C {
		srv.mu.Lock()
		still := srv.owner == s
		srv.mu.Unlock()
		if !still {
			return
		}
		if gap, was := clock.away(time.Now()); was {
			if s.leaseLeft() < leaseAfterAway {
				s.renew(leaseAfterAway)
			}
			log.Printf("the machine was away for %s (%s): the lease waits for the app's next ping", gap.Round(time.Second), s.who)
			continue
		}
		if s.leaseLeft() <= 0 && srv.leaseLapsed(s) {
			return
		}
	}
}

// leaseLapsed tears down the tunnel of a session whose lease has run out, and
// says whether there is nothing left to watch. The lease and the owner are read
// again in the turn: a ping or a stop may have come while it was waited for.
func (srv *server) leaseLapsed(s *session) bool {
	srv.turns.tunnel.Lock()
	defer srv.turns.tunnel.Unlock()
	srv.mu.Lock()
	owned := srv.owner == s
	srv.mu.Unlock()
	if !owned {
		return true
	}
	if s.leaseLeft() > 0 {
		return false
	}
	log.Printf("lease expired (%s): tearing the tunnel down", s.who)
	// Tear down BEFORE telling anyone: the client that let its lease lapse is
	// quite likely the one that stopped reading.
	srv.stopTunnel()
	srv.keepBlock()
	s.write(&api.Response{Log: &api.LogLine{Src: "helper", Lvl: "warn",
		Text: "lease expired — the app stopped pinging, tunnel closed"}})
	s.write(&api.Response{Status: &api.Status{Running: false}})
	return true
}

// stackFromConfig is the tun inbound's stack. sing-box's default is not
// gvisor, so a missing one counts as needing the inbound rule.
func stackFromConfig(raw []byte) string {
	var doc struct {
		Inbounds []struct {
			Type  string `json:"type"`
			Stack string `json:"stack"`
		} `json:"inbounds"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		return ""
	}
	for _, in := range doc.Inbounds {
		if in.Type == "tun" {
			return in.Stack
		}
	}
	return ""
}
