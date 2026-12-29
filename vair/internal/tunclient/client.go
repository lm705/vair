// Package tunclient is the app's side of the privileged helper: the Linux
// helper, and the Windows helper service. The app never runs with the rights a
// tunnel needs; this package is the whole of what it may do to the half that
// does — connect, hand over a validated config, keep a lease alive, stop, and on
// Windows ask for the blocks and firewall rules it used to put up itself.
//
// Nothing here generates a configuration; that stays with the rest of the
// engine code. This is transport. How a connection is opened, and how a missing
// or unreachable helper is explained, is per platform (client_linux.go,
// client_windows.go).
package tunclient

import (
	"errors"
	"fmt"
	"net"
	"runtime"
	"sync"
	"sync/atomic"
	"time"

	"vair/helper/api"
)

// What the client has to say without being asked goes to the program through
// these; core sets them before anything is dialled.
var (
	// Logf receives the client's own few lines.
	Logf = func(level, format string, args ...interface{}) {}
	// HelperLine receives a line the helper sent: its engine's, or its own.
	HelperLine = func(src, level, text string) {}
	// EngineStopped is told that the engine of h's tunnel ended by itself.
	EngineStopped = func(h *Client) {}
	// ConnectionLost is told that the connection of h's tunnel ended, and not by
	// Close: the helper stopped or crashed, and the tunnel went with it.
	ConnectionLost = func(h *Client) {}
	// DPIChanged is told the state of the DPI-bypass engine when it changed by
	// itself.
	DPIChanged = func(api.DPIState) {}
)

// dial opens the connections this package makes for itself.
var dial = Dial

// SetDialForTest puts a stand-in behind them; the returned function puts the
// real one back.
func SetDialForTest(f func() (*Client, error)) (restore func()) {
	old := dial
	dial = f
	return func() { dial = old }
}

// Client is one connection to the helper, owning one tunnel.
type Client struct {
	conn *api.Conn
	nc   net.Conn
	// writeMu lets one request out at a time, each under its own deadline.
	writeMu sync.Mutex

	mu   sync.Mutex
	next uint64
	// replies routes an answer back to whoever sent the request. The read loop
	// owns the socket, so every caller waits on a channel rather than reading.
	replies map[uint64]chan *api.Response

	closeOnce sync.Once
	closed    atomic.Bool // Close was called: the end is ours
	done      chan struct{}

	// The kill-switch as this connection last set it, and what it is built
	// from: kill_switch requests after start_tun carry the same addresses.
	blockMu   sync.Mutex
	block     bool
	serverIPs []string

	// follows: another tunnel starts right after this one's stop.
	follows atomic.Bool
}

// TunnelFollows says, before StopForHandover, that the next tunnel starts at once.
func (h *Client) TunnelFollows() { h.follows.Store(true) }

// HoldsBlock reports whether this tunnel's kill-switch is up.
func (h *Client) HoldsBlock() bool {
	h.blockMu.Lock()
	defer h.blockMu.Unlock()
	return h.block
}

// SetKillSwitch puts the block up or takes it down for the running tunnel.
// allowLAN and ipv6Around are what the block lets past, as StartTUN takes them.
func (h *Client) SetKillSwitch(on, allowLAN, ipv6Around bool) error {
	h.blockMu.Lock()
	ips := h.serverIPs
	h.blockMu.Unlock()
	if _, err := h.call(&api.Request{Op: api.OpKillSwitch, KillSwitch: on, AllowLAN: allowLAN, IPv6Around: ipv6Around, ServerIPs: ips}, 15*time.Second); err != nil {
		return err
	}
	h.blockMu.Lock()
	h.block = on
	h.blockMu.Unlock()
	return nil
}

// AllowServers tells the running tunnel's block which servers the engines dial
// from now on. The block on Windows lets the engines through by their programs
// and needs no telling.
func (h *Client) AllowServers(ips []string, allowLAN, ipv6Around bool) error {
	h.blockMu.Lock()
	h.serverIPs = ips
	h.blockMu.Unlock()
	if runtime.GOOS == "windows" || !h.HoldsBlock() {
		return nil
	}
	return h.SetKillSwitch(true, allowLAN, ipv6Around)
}

// StopForHandover stops the tunnel and leaves its block for the next one — the
// teardown of a switch. The helper takes the block down itself if no tunnel
// follows within BlockHandoverSec; a disconnect takes it down at once. kept
// says there was a block to leave; it stands even when the helper did not
// answer, since a block outlives the helper that put it up.
func (h *Client) StopForHandover() (kept bool, err error) {
	keep := h.HoldsBlock()
	_, err = h.call(&api.Request{Op: api.OpStop, KeepBlock: keep, TunnelFollows: keep && h.follows.Load()}, 15*time.Second)
	return keep, err
}

// New completes the handshake on a connection the platform's
// Dial opened.
func New(nc net.Conn) (*Client, error) {
	h := &Client{
		conn:    api.NewConn(nc),
		nc:      nc,
		replies: make(map[uint64]chan *api.Response),
		done:    make(chan struct{}),
	}
	go h.readLoop()

	resp, err := h.call(&api.Request{Op: api.OpHello, Protocol: api.ProtocolVersion}, 5*time.Second)
	if err != nil {
		h.Close()
		return nil, err
	}
	if err := api.CheckProtocol(resp.Protocol); err != nil {
		h.Close()
		return nil, err
	}
	lastVersion.Store(resp.Version)
	return h, nil
}

var lastVersion atomic.Value

// LastVersion is the version the helper last said it was, for a tester's
// report; "" until one has answered.
func LastVersion() string {
	v, _ := lastVersion.Load().(string)
	return v
}

// Done is closed when the connection has ended, from either side.
func (h *Client) Done() <-chan struct{} { return h.done }

// readLoop is the only reader. It routes answers by id and turns the helper's
// unsolicited frames into log lines, which is how the engine's output reaches
// the app's log panel looking exactly as it does when the app spawns the engine
// itself.
func (h *Client) readLoop() {
	defer close(h.done)
	for {
		resp, err := h.conn.ReadResponse()
		if err != nil {
			h.failPending(err)
			return
		}
		if resp.ID == 0 {
			if resp.Log != nil {
				HelperLine(resp.Log.Src, resp.Log.Lvl, resp.Log.Text)
			}
			// An unsolicited status means the helper's own view changed without
			// us asking — today, an engine that died. Acting on it is what keeps
			// the app from showing a connection that has already ended.
			if resp.Status != nil && !resp.Status.Running {
				go EngineStopped(h)
			}
			// Likewise for the bypass: its engine exited and the helper has given
			// up restarting it. Only the connection that owns the engine is sent
			// this.
			if resp.DPI != nil {
				go DPIChanged(*resp.DPI)
			}
			continue
		}
		h.mu.Lock()
		ch := h.replies[resp.ID]
		delete(h.replies, resp.ID)
		h.mu.Unlock()
		if ch != nil {
			ch <- resp
		}
	}
}

func (h *Client) failPending(err error) {
	h.mu.Lock()
	for id, ch := range h.replies {
		ch <- &api.Response{ID: id, Error: "helper connection lost: " + err.Error()}
		delete(h.replies, id)
	}
	h.mu.Unlock()
}

func (h *Client) call(req *api.Request, timeout time.Duration) (*api.Response, error) {
	h.mu.Lock()
	h.next++
	req.ID = h.next
	ch := make(chan *api.Response, 1)
	h.replies[req.ID] = ch
	h.mu.Unlock()

	h.writeMu.Lock()
	h.nc.SetWriteDeadline(time.Now().Add(timeout)) //nolint:errcheck
	err := h.conn.WriteRequest(req)
	h.nc.SetWriteDeadline(time.Time{}) //nolint:errcheck
	h.writeMu.Unlock()
	if err != nil {
		// Half a request may be on its way, and nothing after it would be read
		// right: the connection is over.
		h.hangUp()
		h.mu.Lock()
		delete(h.replies, req.ID)
		h.mu.Unlock()
		return nil, fmt.Errorf("send %s: %w", req.Op, err)
	}

	select {
	case resp := <-ch:
		if resp.Error != "" {
			return resp, errors.New(resp.Error)
		}
		return resp, nil
	case <-time.After(timeout):
		h.mu.Lock()
		delete(h.replies, req.ID)
		h.mu.Unlock()
		return nil, fmt.Errorf("%s timed out after %s", req.Op, timeout)
	case <-h.done:
		return nil, errors.New("helper connection closed")
	}
}

// PutRuleSet stages one rule-set file with the helper and returns the path the
// configuration should name — the helper's answer (protocol 5), or the fixed
// path an older helper uses.
//
// Timeout is generous because this is the one call that carries real data: a
// geosite list is hundreds of kilobytes, and the helper writes it to disk before
// answering.
func (h *Client) PutRuleSet(name string, data []byte) (string, error) {
	resp, err := h.call(&api.Request{
		Op:   api.OpPutRuleSet,
		Name: name,
		Data: data,
	}, 20*time.Second)
	if err != nil {
		return "", err
	}
	if resp.Path != "" {
		return resp.Path, nil
	}
	return api.RuleSetPath(name), nil
}

// Blocks is what a tunnel keeps in besides what comes into it, as the user's
// settings have it; the fields are api.Request's.
type Blocks struct {
	KillSwitch, AllowLAN, IPv6Around bool
	IPv6, IPv6DNS                    bool // BlockIPv6, HoldIPv6DNS
}

// StartTUN hands a configuration over and starts pinging.
//
// The ping is not a health check for us; it is the lease the helper uses to
// decide we are still here. Stopping it — because this process was killed, or
// wedged — is what tears the tunnel down, so the goroutine deliberately has no
// error path that quietly gives up while the process lives.
func (h *Client) StartTUN(cfg []byte, b Blocks, serverIPs []string) (api.Status, error) {
	resp, err := h.call(&api.Request{
		Op:          api.OpStartTUN,
		Config:      cfg,
		LeaseSec:    api.DefaultLeaseSec,
		KillSwitch:  b.KillSwitch,
		AllowLAN:    b.AllowLAN,
		IPv6Around:  b.IPv6Around,
		BlockIPv6:   b.IPv6,
		HoldIPv6DNS: b.IPv6DNS,
		ServerIPs:   serverIPs,
	}, 30*time.Second)
	if err != nil {
		return api.Status{}, err
	}
	var st api.Status
	if resp.Status != nil {
		st = *resp.Status
	}
	h.blockMu.Lock()
	h.block, h.serverIPs = b.KillSwitch && st.BlockError == "", serverIPs
	h.blockMu.Unlock()
	go h.keepAlive()
	return st, nil
}

// pingEvery is how often the lease is renewed, pingWait how long one answer is
// waited for. Variables for the tests.
var (
	pingEvery = time.Duration(api.PingIntervalSec) * time.Second
	pingWait  = 5 * time.Second
)

func (h *Client) keepAlive() {
	t := time.NewTicker(pingEvery)
	defer t.Stop()
	for {
		select {
		case <-h.done:
			if !h.closed.Load() {
				ConnectionLost(h)
			}
			return
		case <-t.C:
			// One that is not answered in time is no reason to stop: a helper
			// or a machine that is busy for a few seconds would lose its tunnel
			// when the lease ran out. A connection that is gone closes done.
			h.call(&api.Request{Op: api.OpPing}, pingWait) //nolint:errcheck
		}
	}
}

// Stop asks for a clean teardown. Closing the connection would achieve the same
// thing, but an explicit stop lets the helper report problems.
func (h *Client) Stop() error {
	_, err := h.call(&api.Request{Op: api.OpStop}, 15*time.Second)
	return err
}

func (h *Client) Status() (api.Status, error) {
	resp, err := h.call(&api.Request{Op: api.OpStatus}, 5*time.Second)
	if err != nil {
		return api.Status{}, err
	}
	if resp.Status == nil {
		return api.Status{}, errors.New("helper returned no status")
	}
	return *resp.Status, nil
}

func (h *Client) Close() {
	h.closed.Store(true)
	h.hangUp()
}

func (h *Client) hangUp() { h.closeOnce.Do(func() { h.nc.Close() }) }

// The Windows requests (protocol 5): the blocks and rules the app used to put
// up itself with administrator rights.

// SetPersistentBlock puts the persistent block up (pointed at the tunnel
// running now, if any) or takes every block of that kind down.
func (h *Client) SetPersistentBlock(on, allowLAN bool) (api.BlockState, error) {
	resp, err := h.call(&api.Request{Op: api.OpPersistentBlock, Enable: on, AllowLAN: allowLAN}, 30*time.Second)
	if err != nil {
		return api.BlockState{}, err
	}
	if resp.Block != nil {
		return *resp.Block, nil
	}
	return api.BlockState{}, nil
}

// SetSessionBlock puts the proxy kill-switch's block up, or takes it down —
// keep hands it over for BlockHandoverSec instead.
func (h *Client) SetSessionBlock(on, allowLAN, keep bool) error {
	_, err := h.call(&api.Request{Op: api.OpSessionBlock, Enable: on, AllowLAN: allowLAN, KeepBlock: keep}, 30*time.Second)
	return err
}

// Firewall sets the inbound rules: the web interface's port and the LAN
// proxy's two; 0 removes a rule.
func (h *Client) Firewall(remotePort, lanHTTP, lanSocks int) error {
	_, err := h.call(&api.Request{Op: api.OpFirewall, RemotePort: remotePort, LANHTTPPort: lanHTTP, LANSocksPort: lanSocks}, 60*time.Second)
	return err
}

// QuickBlockState is BlockStatus without the question about a 2.6.0
// firewall block, which costs the service a PowerShell launch: the state the
// status request carries. For the frequent checks.
func (h *Client) QuickBlockState() (api.BlockState, error) {
	resp, err := h.call(&api.Request{Op: api.OpStatus}, 10*time.Second)
	if err != nil {
		return api.BlockState{}, err
	}
	if resp.Block == nil {
		return api.BlockState{}, ErrNoBlockState
	}
	return *resp.Block, nil
}

// ErrNoBlockState is QuickBlockState's answer from a helper of a version that
// does not say.
var ErrNoBlockState = errors.New("helper returned no block state")

// BlockStatus says which blocks stand.
func (h *Client) BlockStatus() (api.BlockState, error) {
	resp, err := h.call(&api.Request{Op: api.OpBlockStatus}, 30*time.Second)
	if err != nil {
		return api.BlockState{}, err
	}
	if resp.Block == nil {
		return api.BlockState{}, errors.New("helper returned no block state")
	}
	return *resp.Block, nil
}

// The DPI-bypass engine (protocol 6). The engine belongs to the connection that
// started it, so these share one kept-open connection (core's dpiClient) —
// a connection per call would hand the engine straight back on close.

// PutDPIBundle stages a signed bundle: the helper verifies the signature and
// every checksum before it unpacks anything. The timeout is generous because
// this call carries the archive, which the helper writes to disk.
func (h *Client) PutDPIBundle(manifest []byte, sig string, bundle []byte) (api.DPIState, error) {
	resp, err := h.call(&api.Request{Op: api.OpPutDPIBundle, Manifest: manifest, Sig: sig, Bundle: bundle}, 60*time.Second)
	if err != nil {
		return api.DPIState{}, err
	}
	if resp.DPI != nil {
		return *resp.DPI, nil
	}
	return api.DPIState{}, nil
}

// DPIStart runs the engine on a preset the staged bundle defines. serverIPs are
// the VPN servers to keep out of interception while a tunnel is up.
func (h *Client) DPIStart(preset string, services, domains, subnets []string, gameFilter bool, serverIPs []string, vpn *api.DPIVPN) (api.DPIState, error) {
	resp, err := h.call(&api.Request{
		Op:         api.OpDPIStart,
		Preset:     preset,
		Services:   services,
		Domains:    domains,
		Subnets:    subnets,
		GameFilter: gameFilter,
		ServerIPs:  serverIPs,
		VPN:        vpn,
	}, 30*time.Second)
	if err != nil {
		return api.DPIState{}, err
	}
	if resp.DPI != nil {
		return *resp.DPI, nil
	}
	return api.DPIState{}, nil
}

// DPIStop ends the engine. Closing the connection would stop it too, but an
// explicit stop keeps the connection for a later start and lets the helper
// report a problem.
func (h *Client) DPIStop() error {
	_, err := h.call(&api.Request{Op: api.OpDPIStop}, 15*time.Second)
	return err
}

// DPIStatus reports whether the engine runs, its preset, the staged bundle's
// version, and any conflicting tool.
func (h *Client) DPIStatus() (api.DPIState, error) {
	resp, err := h.call(&api.Request{Op: api.OpDPIStatus}, 10*time.Second)
	if err != nil {
		return api.DPIState{}, err
	}
	if resp.DPI == nil {
		return api.DPIState{}, errors.New("helper returned no DPI state")
	}
	return *resp.DPI, nil
}

// DPIManifest returns what the staged bundle offers — presets and sets by id
// and name — for the settings screen's pickers.
func (h *Client) DPIManifest() (api.DPIManifest, error) {
	resp, err := h.call(&api.Request{Op: api.OpDPIManifest}, 10*time.Second)
	if err != nil {
		return api.DPIManifest{}, err
	}
	if resp.DPIManifest != nil {
		return *resp.DPIManifest, nil
	}
	return api.DPIManifest{}, nil
}

// DPIVPNTargets hands the running engine a new list of VPN servers. An error
// means the list needs a new start (a new port, kind or kept-out address).
func (h *Client) DPIVPNTargets(targets []api.DPIVPNTarget) error {
	_, err := h.call(&api.Request{Op: api.OpDPIVPNTargets, VPN: &api.DPIVPN{Targets: targets}}, 15*time.Second)
	return err
}

// DPILists returns the domains of the named services from the staged bundle's
// lists, so their sites can be routed around the VPN.
func (h *Client) DPILists(services []string) (map[string][]string, error) {
	resp, err := h.call(&api.Request{Op: api.OpDPILists, Services: services}, 15*time.Second)
	if err != nil {
		return nil, err
	}
	return resp.DPILists, nil
}

// Diagnostics asks for what only the helper can see: the end of its own log
// and the filtering other programs have set up.
func (h *Client) Diagnostics() (*api.Diagnostics, error) {
	resp, err := h.call(&api.Request{Op: api.OpDiagnostics}, 20*time.Second)
	if err != nil {
		return nil, err
	}
	if resp.Diagnostics == nil {
		return nil, errors.New("the service sent nothing")
	}
	return resp.Diagnostics, nil
}
