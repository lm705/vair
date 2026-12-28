package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"sync"
	"syscall"
	"time"

	"vair/helper/api"
	"vair/helper/dpirun"
	"vair/helper/validate"
	"vair/internal/osutil"
)

// allowedPaths are the only directories a config may reference: the packaged
// rule-sets and the staged ones, not the rest of the helper's own directory.
// Both are root-owned, which is what lets the validator compare paths lexically
// instead of chasing symlinks — see helper/validate.
var allowedPaths = []string{"/usr/lib/vair/rulesets", api.RuleSetDir}

func run(o options) (err error) {
	if o.install || o.uninstall || o.repair || o.stop {
		return errors.New("the service flags are for Windows; on Linux the package manages the helper")
	}
	// A block a killed helper left is taken over by the one that starts
	// (adoptBlock). One that cannot start would leave the machine offline.
	defer func() {
		if err != nil {
			removeKillSwitch()
		}
	}()
	if o.cleanup {
		return cleanupLeftovers()
	}
	// The journal keeps the log; the ring keeps the end of it for a
	// diagnostics report, which the app's user may not read from the journal.
	log.SetOutput(io.MultiWriter(os.Stderr, helperLog))
	if os.Geteuid() != 0 {
		// Not a permission check — the kernel makes that for us. This is so the
		// failure reads as "you started it wrong" rather than as a mysterious
		// EPERM from the first netlink call.
		return errors.New("must run as root; it is meant to be started by systemd")
	}
	if err := cleanupLeftovers(); err != nil {
		return err
	}

	ln, err := net.Listen("unix", api.SocketPath)
	if err != nil {
		return fmt.Errorf("listen on %s: %w", api.SocketPath, err)
	}
	defer ln.Close()
	// 0660 AND the directory's group.
	//
	// The group is not automatic: a new file takes the creating process's group,
	// which here is root — so a socket left alone is root:root 0660 and the user
	// the whole scheme exists for cannot open it. Measured, not assumed: the
	// first end-to-end run failed with EACCES on connect.
	//
	// The group is READ from the directory rather than configured here, so
	// whatever group the unit's RuntimeDirectory was given is the one that
	// applies, with nothing duplicated between the unit and the code.
	if err := os.Chmod(api.SocketPath, 0o660); err != nil {
		return fmt.Errorf("chmod socket: %w", err)
	}
	if gid, err := dirGroup(api.DirPath); err == nil {
		if err := os.Chown(api.SocketPath, 0, gid); err != nil {
			return fmt.Errorf("chown socket to gid %d: %w", gid, err)
		}
	} else {
		return fmt.Errorf("read the group of %s: %w", api.DirPath, err)
	}

	account, err := servedAccount(os.Getenv(api.AccountVar))
	if err != nil {
		return err
	}

	t := &tunnel{}
	// The DPI bundle is persistent state (it survives reboots and is updated out
	// of band), so it lives under /var/lib, not the /run tmpfs the socket is on.
	// 0755, not 0700: nfqws2 reads the bundle's Lua and host-lists after dropping
	// to an unprivileged uid, so the tree has to be world-traversable — the files
	// it reads are world-readable too (see zapret.Unpack). The engine sits beside
	// sing-box, installed by the package; both are root-owned and read-only.
	const dpiBundleDir = "/var/lib/vair/zapret"
	if err := os.MkdirAll(dpiBundleDir, 0o755); err != nil {
		return fmt.Errorf("create %s: %w", dpiBundleDir, err)
	}
	bundles := dpirun.NewStore(dpiBundleDir, version)
	bundles.Load()
	srv := &server{
		account: account,
		tunnel:  t,
		dpi:     &dpiEngineLinux{path: filepath.Join(filepath.Dir(EnginePath), "nfqws2")},
		bundles: bundles,
		tcpts:   dpirun.NewTCPTimestamps(dpiBundleDir),
	}
	// Timestamps an earlier run turned on for a preset and never turned off.
	srv.tcpts.Recover()
	srv.adoptBlock()

	// A signal must tear the tunnel down, not just stop the process. systemctl
	// stop, a package upgrade, a reboot — all of them arrive here, and leaving
	// the tunnel up would leave the machine routing through an interface whose
	// owner is gone.
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGTERM, syscall.SIGINT)
	go func() {
		<-sig
		log.Print("shutting down: tearing the tunnel and the DPI engine down first")
		srv.turns.close(closeWait)
		t.stop()
		srv.dropBlock()     // nobody is left to take it down
		srv.stopDPIEngine() // ends nfqws2 and drops its nft table
		ln.Close()
		os.Remove(api.SocketPath) //nolint:errcheck
		os.Exit(0)
	}()

	log.Printf("listening on %s (protocol %d)", api.SocketPath, api.ProtocolVersion)
	for {
		conn, err := ln.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return nil
			}
			return fmt.Errorf("accept: %w", err)
		}
		go srv.serve(conn)
	}
}

// server is the shared state behind every connection.
type server struct {
	// account is the uid served beside root's; "" is anyone the socket's group
	// lets in (a drop-in written before AccountVar, or by hand).
	account string

	tunnel *tunnel

	// turns is taken before mu, by whoever starts, stops or blocks.
	turns turns
	// run counts the starts, under the tunnel's turn: the news of an engine
	// that died is about its own run and no later one.
	run int

	mu sync.Mutex
	// owner is the connection that started the running tunnel. Only it may stop
	// or replace the tunnel, and when it goes away the tunnel goes with it.
	owner *session
	// kept takes down a kill-switch left standing for the next tunnel (a stop
	// with keep_block) if none has come by then. Nil when nothing is waiting.
	kept *osutil.AwakeTimer
	// blockIface and blockNets are the running tunnel's interface and prefixes,
	// which a kill_switch request after start_tun builds the block from.
	blockIface string
	blockNets  []string

	// The DPI-bypass engine (protocol 6). One nfqws2 per machine, like the
	// tunnel, owned by the connection that started it; see dpi_handlers_linux.go.
	dpi      dpiRunner
	bundles  *dpirun.Store
	dpiOwner *session
	// tcpts holds the machine's TCP timestamps on while a preset that fools
	// with them runs (see dpi_tcpts.go).
	tcpts *dpirun.TCPTimestamps
}

// servedAccount reads AccountVar. A value that is not a uid stops the service
// rather than open it to the whole group.
func servedAccount(v string) (string, error) {
	if v == "" {
		return "", nil
	}
	if _, err := strconv.ParseUint(v, 10, 32); err != nil {
		return "", fmt.Errorf("%s: %q is not a uid", api.AccountVar, v)
	}
	return v, nil
}

// serves says whether uid may use the service. The socket's group lets in every
// account that has it, and on some systems all accounts share one; what the
// service does — the machine's routes, its firewall, a root engine — was agreed
// to by one of them.
func (srv *server) serves(uid string) bool {
	return srv.account == "" || uid == srv.account || uid == "0"
}

// dropBlock takes the kill-switch down now and stops waiting for a successor.
func (srv *server) dropBlock() {
	srv.mu.Lock()
	if srv.kept != nil {
		srv.kept.Stop()
		srv.kept = nil
	}
	srv.mu.Unlock()
	removeKillSwitch()
}

// keepBlock leaves the kill-switch standing for the tunnel that comes next.
//
// A switch to another server is a stop and a start. The block used to go with
// the stop and come back after the start, and between the two the machine had
// neither a tunnel nor a block: everything went out with its own address while
// the new engine came up. Kept, the block holds through the gap — the engine is
// let out by its cgroup to reach the next server — and the next start replaces
// it in one transaction. If nothing comes within BlockHandoverSec it goes: a
// block over no tunnel is a machine with no network and no explanation. Seconds
// the machine was running, that is: after a sleep the app needs them all.
func (srv *server) keepBlock() {
	srv.mu.Lock()
	defer srv.mu.Unlock()
	if srv.kept != nil {
		srv.kept.Stop()
	}
	var t *osutil.AwakeTimer
	t = osutil.AfterAwake(api.BlockHandoverSec*time.Second, func() {
		// A start under way takes the block over or takes it down; let it.
		srv.turns.tunnel.Lock()
		defer srv.turns.tunnel.Unlock()
		srv.mu.Lock()
		mine := srv.kept == t
		if mine {
			srv.kept = nil
		}
		srv.mu.Unlock()
		if mine && !srv.tunnel.running() {
			removeKillSwitch()
			log.Printf("no tunnel came back within %ds: kill-switch down", api.BlockHandoverSec)
		}
	})
	srv.kept = t
}

// handOverBlock keeps the block for the tunnel that comes next, if one stands.
func (srv *server) handOverBlock() {
	if killSwitchPresent() {
		srv.keepBlock()
	} else {
		srv.dropBlock()
	}
}

// adoptBlock takes over the kill-switch of a helper that was killed with a
// tunnel up. It stands on for the grace a block kept by a teardown has: the app
// comes back within it, or the block comes down.
func (srv *server) adoptBlock() {
	if killSwitchPresent() {
		log.Printf("the helper ended with the kill-switch up: it stands for %ds more", api.BlockHandoverSec)
		srv.keepBlock()
	}
}

// session is one client connection.
type session struct {
	c  *api.Conn
	nc net.Conn
	mu sync.Mutex // serialises writes: the encoder is not concurrency-safe

	greeted  bool
	protocol int    // what the hello agreed on (api.NegotiateProtocol)
	uid      string // the caller's account, as the kernel says; "" if unknown
	// ruleSets names the files this session has staged. Touched only by the
	// serve goroutine, which handles one request at a time, so it needs no lock
	// of its own — unlike the write path above, which other goroutines share.
	ruleSets map[string]bool
	// leaseUntil is when this session's tunnel dies without another ping.
	leaseUntil time.Time
	leaseMu    sync.Mutex
}

func (s *session) write(r *api.Response) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.nc.SetWriteDeadline(time.Now().Add(writeTimeout)) //nolint:errcheck
	s.c.WriteResponse(r)                                //nolint:errcheck
	s.nc.SetWriteDeadline(time.Time{})                  //nolint:errcheck
}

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

func (srv *server) serve(nc net.Conn) {
	peer := peerDescription(nc)
	log.Printf("client connected (%s)", peer)

	s := &session{c: api.NewConn(nc), nc: nc}
	if cred := peerCred(nc); cred != nil {
		s.uid = strconv.FormatUint(uint64(cred.Uid), 10)
	}
	defer func() {
		nc.Close()
		srv.leaveTunnel(s, peer)
		srv.leaveDPI(s, peer)
		log.Printf("client gone (%s)", peer)
	}()
	if !srv.serves(s.uid) {
		// Answered, not only closed, so that its Vair can say why.
		log.Printf("refused %s: the service is uid %s's", peer, srv.account)
		if req, err := s.c.ReadRequest(); err == nil {
			s.write(&api.Response{ID: req.ID, Error: "the Vair service was installed for another account of this computer"})
		}
		return
	}

	for {
		req, err := s.c.ReadRequest()
		if err != nil {
			if !errors.Is(err, io.EOF) {
				log.Printf("read from %s: %v", peer, err)
			}
			return
		}
		if req.ID == 0 {
			// id 0 is the helper's own channel for unsolicited frames; a request
			// using it could never be answered unambiguously.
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

// leaveTunnel is what the end of a connection does to the tunnel that was its
// own.
func (srv *server) leaveTunnel(s *session, peer string) {
	srv.turns.tunnel.Lock()
	defer srv.turns.tunnel.Unlock()
	// THE teardown rule: if this connection owned the tunnel, it goes now. A
	// GUI that crashed, was killed, or lost its socket does not get to leave a
	// tunnel behind — the user would be left with a machine routing through an
	// interface no running program admits to owning.
	srv.mu.Lock()
	owned := srv.owner == s
	if owned {
		srv.owner = nil
	}
	srv.mu.Unlock()
	if owned {
		log.Printf("owner disconnected (%s): tearing the tunnel down", peer)
		srv.tunnel.stop()
		// Handed over rather than dropped, as on Windows: an app that crashed
		// comes back within the grace, and until then nothing leaves outside
		// the tunnel it was protecting. One that quit has asked for a stop
		// first, and that took the block down.
		srv.handOverBlock()
	}
	// Staged rule-sets belong to the session that sent them, and this is where
	// they go — NOT in stop(). Switching servers is stop-then-start on one
	// connection, so a stop that deleted them would pull the files out from
	// under the config that was staged moments earlier and hand the engine a
	// dangling path, which sing-box treats as fatal.
	for name := range s.ruleSets {
		os.Remove(api.RuleSetPath(name)) //nolint:errcheck
	}
	os.Remove(api.RuleSetDir) //nolint:errcheck — only succeeds once empty
}

// leaveDPI stops the DPI engine with the connection that started it, as the
// tunnel goes with its own; a crashed app does not leave nfqws2 running.
func (srv *server) leaveDPI(s *session, peer string) {
	srv.turns.dpi.Lock()
	defer srv.turns.dpi.Unlock()
	srv.mu.Lock()
	mine := srv.dpiOwner == s
	srv.mu.Unlock()
	if mine {
		log.Printf("DPI owner disconnected (%s): stopping the DPI engine", peer)
		srv.stopDPIEngine()
	}
}

func (srv *server) handle(s *session, req *api.Request) {
	if err := api.RefuseOp(req.Op, s.protocol); err != nil {
		s.write(&api.Response{ID: req.ID, Error: err.Error()})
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
		// Both sides report their version and each decides for itself; the
		// helper does not refuse an older GUI here, because the GUI's message
		// ("reinstall the helper") is the one the user can act on. It answers
		// in the GUI's own protocol when it still speaks it, so an older Vair
		// keeps working with a newer helper (api.MinProtocolVersion).
		s.protocol = api.NegotiateProtocol(req.Protocol)
		s.write(&api.Response{ID: req.ID, OK: true, Protocol: s.protocol, Version: version})

	case api.OpStatus:
		st := srv.tunnel.status()
		if left := s.leaseLeft(); left > 0 {
			st.LeaseExpiresInSec = int(left.Seconds())
		}
		s.write(&api.Response{ID: req.ID, OK: true, Status: &st,
			Block: &api.BlockState{Known: true, Session: killSwitchPresent(), Lookups: true}})

	case api.OpPing:
		lease := leaseDuration(req.LeaseSec)
		s.renew(lease)
		s.write(&api.Response{ID: req.ID, OK: true})

	case api.OpPutRuleSet:
		if err := srv.putRuleSet(s, req); err != nil {
			s.write(&api.Response{ID: req.ID, Error: err.Error()})
			return
		}
		// Protocol 5 says where the set went, so a client does not have to
		// know the helper's directories; here it is the fixed one.
		s.write(&api.Response{ID: req.ID, OK: true, Path: api.RuleSetPath(req.Name)})

	case api.OpStartTUN:
		if err := srv.startTUN(s, req); err != nil {
			s.write(&api.Response{ID: req.ID, Error: err.Error()})
			return
		}
		st := srv.tunnel.status()
		s.write(&api.Response{ID: req.ID, OK: true, Status: &st})

	case api.OpStop:
		srv.mu.Lock()
		owned := srv.owner == s
		srv.mu.Unlock()
		if !owned && srv.tunnel.running() {
			s.write(&api.Response{ID: req.ID, Error: "another client owns the tunnel"})
			return
		}
		srv.tunnel.stop()
		if req.KeepBlock {
			srv.handOverBlock()
		} else {
			srv.dropBlock()
		}
		srv.mu.Lock()
		if srv.owner == s {
			srv.owner = nil
		}
		srv.mu.Unlock()
		s.write(&api.Response{ID: req.ID, OK: true})

	case api.OpKillSwitch:
		if err := srv.setKillSwitch(s, req); err != nil {
			s.write(&api.Response{ID: req.ID, Error: err.Error()})
			return
		}
		s.write(&api.Response{ID: req.ID, OK: true})

	case api.OpPutDPIBundle:
		if err := srv.putDPIBundle(s, req); err != nil {
			s.write(&api.Response{ID: req.ID, Error: err.Error()})
			return
		}
		s.write(&api.Response{ID: req.ID, OK: true, DPI: srv.dpiStatus()})

	case api.OpDPIStart:
		if err := srv.startDPI(s, req); err != nil {
			s.write(&api.Response{ID: req.ID, Error: err.Error()})
			return
		}
		s.write(&api.Response{ID: req.ID, OK: true, DPI: srv.dpiStatus()})

	case api.OpDPIStop:
		if err := srv.stopDPI(s); err != nil {
			s.write(&api.Response{ID: req.ID, Error: err.Error()})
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
			s.write(&api.Response{ID: req.ID, Error: err.Error()})
			return
		}
		s.write(&api.Response{ID: req.ID, OK: true, DPILists: lists})

	case api.OpDPIVPNTargets:
		if err := srv.updateDPIVPNTargets(s, req); err != nil {
			s.write(&api.Response{ID: req.ID, Error: err.Error()})
			return
		}
		s.write(&api.Response{ID: req.ID, OK: true, DPI: srv.dpiStatus()})

	case api.OpLookup:
		s.write(srv.lookup(req))

	case api.OpDiagnostics:
		s.write(&api.Response{ID: req.ID, OK: true, Diagnostics: srv.diagnostics(s)})

	default:
		s.write(&api.Response{ID: req.ID, Error: fmt.Sprintf("unknown op %q", req.Op)})
	}
}

// putRuleSet stores one rule-set for this session's next tunnel.
func (srv *server) putRuleSet(s *session, req *api.Request) error {
	if !ruleSetName.MatchString(req.Name) {
		return fmt.Errorf("%q is not an acceptable rule-set name", req.Name)
	}
	if len(req.Data) == 0 {
		return errors.New("rule-set is empty")
	}
	if len(req.Data) > api.MaxRuleSetBytes {
		return fmt.Errorf("rule-set is %d bytes, over the %d limit", len(req.Data), api.MaxRuleSetBytes)
	}

	if _, replacing := s.ruleSets[req.Name]; len(s.ruleSets) >= api.MaxRuleSets && !replacing {
		return fmt.Errorf("no more than %d rule-sets per session", api.MaxRuleSets)
	}

	// 0700: nothing but root reads these, and the caller must not be able to
	// swap a file between staging it and the engine opening it.
	if err := os.MkdirAll(api.RuleSetDir, 0o700); err != nil {
		return fmt.Errorf("create %s: %w", api.RuleSetDir, err)
	}
	if err := os.WriteFile(api.RuleSetPath(req.Name), req.Data, 0o600); err != nil {
		return fmt.Errorf("write rule-set: %w", err)
	}

	if s.ruleSets == nil {
		s.ruleSets = make(map[string]bool)
	}
	s.ruleSets[req.Name] = true
	return nil
}

// setKillSwitch is kill_switch: the block put up or taken down for the running
// tunnel, so a switch turned on mid-session protects that session rather than
// the next one. Taking a block down with no tunnel running is allowed too: it
// is how a disconnect ends a block kept for a successor that is not coming.
func (srv *server) setKillSwitch(s *session, req *api.Request) error {
	srv.mu.Lock()
	owned, other := srv.owner == s, srv.owner != nil && srv.owner != s
	iface, nets := srv.blockIface, srv.blockNets
	srv.mu.Unlock()
	if other {
		return errors.New("another client owns the tunnel")
	}
	if !req.KillSwitch {
		srv.dropBlock()
		return nil
	}
	if !owned || !srv.tunnel.running() {
		return errors.New("no tunnel of this connection to protect")
	}
	if err := checkServerIPs(req.ServerIPs); err != nil {
		return err
	}
	return installKillSwitch(iface, nets, req.ServerIPs, req.AllowLAN,
		func(l api.LogLine) { s.write(&api.Response{Log: &l}) })
}

// checkServerIPs is the gate before an address list reaches an nftables script.
func checkServerIPs(ips []string) error {
	if len(ips) > api.MaxServerIPs {
		return fmt.Errorf("at most %d server addresses", api.MaxServerIPs)
	}
	for _, ip := range ips {
		if net.ParseIP(ip) == nil {
			// Straight into an nftables script if it were let through, so it is
			// checked here rather than escaped there.
			return fmt.Errorf("%q is not an address", ip)
		}
	}
	return nil
}

func (srv *server) startTUN(s *session, req *api.Request) error {
	if len(req.Config) == 0 {
		return errors.New("start_tun needs a config")
	}
	// cfg from here on, never req.Config: only cfg is what was checked.
	cfg, err := validate.Config(req.Config, validate.Options{AllowedPathPrefixes: allowedPaths})
	if err != nil {
		// Logged as well as returned: a rejected config is either a bug in the
		// app or someone probing the socket, and both are worth a line in the
		// journal.
		log.Printf("rejected config: %v", err)
		return fmt.Errorf("config rejected: %w", err)
	}

	if err := checkServerIPs(req.ServerIPs); err != nil {
		return err
	}

	hadBlock := killSwitchPresent()
	srv.mu.Lock()
	other := srv.owner != nil && srv.owner != s
	if !other && srv.kept != nil {
		// A block kept for this start: it stands until the new one replaces it.
		srv.kept.Stop()
		srv.kept = nil
	}
	srv.mu.Unlock()
	if other {
		return errors.New("another client owns the tunnel")
	}
	// Same owner asking again means "switch to this config", which is what the
	// app does when the user picks a different server.
	if srv.tunnel.running() {
		srv.tunnel.stop()
	}
	srv.run++
	run := srv.run
	// What a failed start leaves: a block that stood before it (a switch, an
	// AUTO candidate) stays for its grace — a failed candidate must not let
	// traffic out before the next one. One this start put up comes down.
	failed := func(err error) error {
		if hadBlock {
			srv.handOverBlock()
		} else {
			srv.dropBlock()
		}
		return err
	}

	iface := ifaceFromConfig(cfg)
	nets := tunNetsFromConfig(cfg)
	logf := func(l api.LogLine) { s.write(&api.Response{Log: &l}) }

	// With the kill-switch, the block goes up before the engine, not after it.
	// The block names the tunnel interface, which exists only once the engine
	// runs — and by then the engine has reached the server and the routes have
	// changed, and what programs sent in those seconds went out on the
	// ordinary connection. So first the table without the interface: loopback,
	// the server addresses, the engine by its cgroup and, unless blocked, the
	// local network; the full one replaces it in one transaction below. The
	// table drops packets, not connections, so one opened before the connect
	// is held from its next packet on.
	if req.KillSwitch {
		if err := installKillSwitch("", nets, req.ServerIPs, req.AllowLAN, logf); err != nil {
			return failed(err)
		}
	}
	// With every tunnel, whatever the settings (see guard_linux.go), and before
	// the engine: its redirect of DNS queries is in force from the moment it
	// runs.
	var v6 *ipv6Block
	if req.BlockIPv6 || req.HoldIPv6DNS {
		v6 = &ipv6Block{servers: req.ServerIPs, dnsOnly: !req.BlockIPv6}
	}
	if err := installGuard(iface, nets, v6); err != nil {
		return failed(fmt.Errorf("tunnel guard: %w", err))
	}
	if err := srv.tunnel.start(cfg, iface,
		logf,
		func() { srv.engineDied(s, run) }); err != nil {
		removeGuard()
		return failed(err)
	}

	srv.mu.Lock()
	srv.blockIface, srv.blockNets = iface, nets
	srv.mu.Unlock()

	// Now with the interface the engine has created, replacing the table from
	// before the engine in one transaction.
	if req.KillSwitch {
		if err := installKillSwitch(iface, nets, req.ServerIPs, req.AllowLAN, logf); err != nil {
			srv.tunnel.stop()
			return failed(err)
		}
	} else {
		removeKillSwitch()
	}

	// An engine that ends later than this is engineDied's.
	if err := srv.tunnel.up(); err != nil {
		return failed(err)
	}
	srv.mu.Lock()
	srv.owner = s
	srv.mu.Unlock()

	lease := leaseDuration(req.LeaseSec)
	s.renew(lease)
	go srv.watchLease(s, lease)
	return nil
}

// engineDied is the engine of s's start number run ending without being asked
// to. The owner is told in a form it can act on — an unsolicited status frame —
// rather than only as a log line it would have to parse; without it the app goes
// on showing a connection that no longer exists. In its turn, and only when
// that tunnel is still the one there is.
//
// The block stands on for the reconnect the app makes, for as long as one kept
// by a stop does. It used to stay with nothing to take it down: an app that went
// away instead of asking for a stop left the machine offline until the service
// was restarted.
func (srv *server) engineDied(s *session, run int) {
	srv.turns.tunnel.Lock()
	defer srv.turns.tunnel.Unlock()
	srv.mu.Lock()
	current := srv.owner == s && srv.run == run
	if current {
		srv.owner = nil
	}
	srv.mu.Unlock()
	if !current {
		return
	}
	s.write(&api.Response{Status: &api.Status{Running: false}})
	srv.handOverBlock()
}

// watchLease tears the tunnel down when the pings stop.
//
// The disconnect path above covers a GUI that died. This covers one that is
// still connected but wedged — a hung process holds its socket open forever,
// and without a lease the tunnel would outlive it indefinitely.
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
			log.Printf("the machine was away for %s: the lease waits for the app's next ping", gap.Round(time.Second))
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
	log.Print("lease expired: tearing the tunnel down")
	// Tear down BEFORE telling anyone. The client that let its lease lapse is
	// quite likely the one that stopped reading, and notifying it first put a
	// blocking write in front of the teardown — which is how a 3-second lease
	// survived twenty seconds in testing.
	srv.tunnel.stop()
	// The kill-switch stays for the reconnect the app makes on hearing of this,
	// as it does on Windows and for a stop with keep_block; if none comes it
	// goes after BlockHandoverSec. Dropped here, it let every program out with
	// its own address the moment the tunnel went — found in the VM, where a
	// 25-second freeze of the machine outran the 10-second pings.
	srv.handOverBlock()
	srv.mu.Lock()
	srv.owner = nil
	srv.mu.Unlock()
	s.write(&api.Response{Log: &api.LogLine{
		Src: "helper", Lvl: "warn",
		Text: "lease expired — the app stopped pinging, tunnel closed",
	}})
	// The status frame is what the app acts on (tunnelLost). With the log line
	// alone it went on showing a connection, the kill-switch and a passed leak
	// check while traffic left with the machine's own address.
	s.write(&api.Response{Status: &api.Status{Running: false}})
	return true
}

// tunNetsFromConfig returns the tunnel's own prefixes — the addresses of the
// TUN inbound, masked — which the kill-switch lets through by destination (see
// killSwitchScript). Only prefixes that parse: this names what the block
// allows, so anything else is left out rather than guessed at.
func tunNetsFromConfig(raw []byte) []string {
	var doc struct {
		Inbounds []struct {
			Type    string   `json:"type"`
			Address []string `json:"address"`
		} `json:"inbounds"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil
	}
	var out []string
	for _, in := range doc.Inbounds {
		if in.Type != "tun" {
			continue
		}
		for _, a := range in.Address {
			if _, n, err := net.ParseCIDR(a); err == nil {
				out = append(out, n.String())
			}
		}
	}
	return out
}

// peerDescription names the process on the other end for the journal. Purely
// informational — the access decision was made by the socket's permissions
// before this connection existed.
func peerDescription(nc net.Conn) string {
	cred := peerCred(nc)
	if cred == nil {
		return "unknown"
	}
	return fmt.Sprintf("pid=%d uid=%d", cred.Pid, cred.Uid)
}

// peerCred is the kernel's word on the process at the other end, nil if it
// gives none.
func peerCred(nc net.Conn) *syscall.Ucred {
	uc, ok := nc.(*net.UnixConn)
	if !ok {
		return nil
	}
	raw, err := uc.SyscallConn()
	if err != nil {
		return nil
	}
	var cred *syscall.Ucred
	var credErr error
	raw.Control(func(fd uintptr) { //nolint:errcheck
		cred, credErr = syscall.GetsockoptUcred(int(fd), syscall.SOL_SOCKET, syscall.SO_PEERCRED)
	})
	if credErr != nil {
		return nil
	}
	return cred
}

// dirGroup returns the group owning a directory — the group systemd was told to
// give the runtime directory, and therefore the group allowed to talk to us.
func dirGroup(path string) (int, error) {
	fi, err := os.Stat(path)
	if err != nil {
		return 0, err
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, errors.New("stat returned no unix metadata")
	}
	return int(st.Gid), nil
}
