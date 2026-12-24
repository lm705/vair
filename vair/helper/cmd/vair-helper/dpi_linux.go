//go:build linux

package main

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"os/exec"
	"strings"
	"sync"
	"syscall"
	"time"

	"vair/helper/api"
	"vair/helper/dpirun"
	"vair/helper/zapret"
)

// The Linux DPI engine: nfqws2, the twin of winws2, reading the nfqueue the
// nftables rules feed. It is the Linux side of dpi_windows.go's dpiEngine and
// satisfies the same dpiRunner interface, so the handler code treats the two
// alike. What is Linux-specific is here: the nft table goes up before nfqws2 and
// comes down with it, and the child is tied to the helper with Pdeathsig rather
// than a Windows job object.
//
// As on Windows, nothing here judges whether a recipe works — that is the
// preset's and the beta's. This supervises the process and holds the firewall
// rules around it.

// dpiQueue is the nfqueue number the rules send captured traffic to and nfqws2
// reads with --qnum. A fixed number is fine: there is one DPI engine per host.
const dpiQueue = 200

// dpiEngineLinux runs and supervises nfqws2 and owns the DPI nft table.
type dpiEngineLinux struct {
	path string // nfqws2, fixed by the install

	mu        sync.Mutex
	cmd       *exec.Cmd
	exited    chan struct{}
	cwd       string
	args      []string
	preset    string
	logf      func(api.LogLine)
	onGiveUp  func()
	tail      []string
	want      bool
	gen       int
	excludeV4 []string // addresses kept out of interception (fakeip, servers)
	excludeV6 []string
	tcpPorts  []zapret.PortRange // what the nft rules queue; nil means the defaults
	udpPorts  []zapret.PortRange
	hs        dpiHandshakes // the UDP VPN servers, of which only the handshake is queued
}

// configureExcludes sets the addresses the nft rules must let past (the fakeip
// range and the VPN servers). Called by the handler before start.
func (d *dpiEngineLinux) configureExcludes(v4, v6 []string) {
	d.mu.Lock()
	d.excludeV4, d.excludeV6 = v4, v6
	d.mu.Unlock()
}

// configureCapture sets the ports the nft rules send to the queue — what
// winws2 is told in its own argv. Called by the handler before start, with the
// defaults plus the ports the command line's profiles filter on.
func (d *dpiEngineLinux) configureCapture(tcp, udp []zapret.PortRange) {
	d.mu.Lock()
	d.tcpPorts, d.udpPorts = tcp, udp
	d.mu.Unlock()
}

// configureHandshakes sets the UDP VPN servers whose handshake alone the nft
// rules queue (see dpiNftScript). Called by the handler before start.
func (d *dpiEngineLinux) configureHandshakes(hs dpiHandshakes) {
	d.mu.Lock()
	d.hs = hs
	d.mu.Unlock()
}

func (d *dpiEngineLinux) Status() api.DPIState {
	d.mu.Lock()
	defer d.mu.Unlock()
	st := api.DPIState{Running: d.want && d.cmd != nil, Preset: d.preset}
	if d.cmd != nil && d.cmd.Process != nil {
		st.PID = d.cmd.Process.Pid
	}
	return st
}

// start puts the nft table up, launches nfqws2 and returns once it has stayed up
// for the startup window or failed within it. On any early failure the table is
// taken back down so a stopped engine never leaves traffic steered into a dead
// queue (bypass keeps it flowing, but the table is still ours to clean).
func (d *dpiEngineLinux) Start(cwd string, args []string, preset string, logf func(api.LogLine), onGiveUp func()) error {
	d.mu.Lock()
	if d.want {
		d.mu.Unlock()
		return errors.New("the DPI engine is already running")
	}
	if st, err := os.Stat(d.path); err != nil || st.IsDir() {
		d.mu.Unlock()
		return fmt.Errorf("nfqws2 is not at %s — reinstall Vair", d.path)
	}
	d.want = true
	d.gen++
	gen := d.gen
	d.cwd, d.args, d.preset, d.logf, d.onGiveUp = cwd, args, preset, logf, onGiveUp
	v4, v6 := d.excludeV4, d.excludeV6
	tcp, udp := d.tcpPorts, d.udpPorts
	hs := d.hs
	d.mu.Unlock()

	// nfqws2 reads packets from an nfqueue, which needs the nfnetlink_queue
	// kernel module. It is usually autoloaded when the queue is first bound, but
	// not on every kernel, so load it before the rules reference the queue (see
	// ensureNfqueueModule).
	ensureNfqueueModule(logf)

	if err := installDPINft(dpiNftScript(dpiQueue, dpiFwmark, v4, v6, tcp, udp, hs)); err != nil {
		d.mu.Lock()
		d.want = false
		d.mu.Unlock()
		return fmt.Errorf("set up the DPI firewall rules: %w", err)
	}

	first := make(chan error, 1)
	go d.supervise(gen, first)
	if err := <-first; err != nil {
		removeDPINft()
		return err
	}
	return nil
}

// stop ends nfqws2, the supervision loop and the nft table.
func (d *dpiEngineLinux) Stop() {
	d.mu.Lock()
	d.want = false
	d.gen++
	cmd, exited := d.cmd, d.exited
	d.cmd, d.preset = nil, ""
	d.mu.Unlock()
	killProc(cmd, exited)
	removeDPINft()
}

// supervise launches nfqws2, waits for its exit, and restarts with backoff until
// a stop is asked or the backoff list is spent. Shares the shape of the Windows
// supervisor; the Linux runner has its own copy so neither file depends on the
// other's build tag.
func (d *dpiEngineLinux) supervise(gen int, first chan error) {
	report := func(err error) {
		if first != nil {
			first <- err
			first = nil
		}
	}
	attempt := 0
	for {
		exited, ready, err := d.launch(gen)
		if err != nil {
			if errors.Is(err, errStaleRunLinux) {
				report(nil)
				return
			}
			if first != nil {
				report(err)
				return
			}
			d.giveUp(gen, "nfqws2 could not be restarted: "+err.Error())
			return
		}

		if dpirun.Settled(exited, ready) {
			attempt = 0 // a run that lasted the window is healthy
			report(nil)
			<-exited // now wait for the real exit
		} else if first != nil {
			report(errors.New(d.lastLine("nfqws2 stopped at startup")))
			d.clear(gen)
			return
		}
		// A restart that ended at once still counts as an attempt below.

		d.mu.Lock()
		stale := d.gen != gen || !d.want
		d.mu.Unlock()
		if stale {
			return
		}
		d.logf(api.LogLine{Src: "helper", Lvl: "warn", Text: "the DPI engine exited on its own"})
		if attempt >= len(dpiRestartBackoff) {
			d.giveUp(gen, "the DPI engine kept exiting and was not restarted again")
			return
		}
		time.Sleep(dpiRestartBackoff[attempt])
		attempt++
	}
}

var errStaleRunLinux = errors.New("this run has been superseded")

// launch starts one nfqws2. The runtime globals the service owns — --uid to drop
// root after the socket is opened, and --fwmark to tag re-injected packets so the
// nft rule lets them past — go in front of the preset's argv.
func (d *dpiEngineLinux) launch(gen int) (exited chan struct{}, ready <-chan struct{}, err error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.gen != gen || !d.want {
		return nil, nil, errStaleRunLinux
	}
	globals := []string{"--uid=65534:65534", fmt.Sprintf("--fwmark=0x%08x", uint32(dpiFwmark))}
	cmd := exec.Command(d.path, append(globals, d.args...)...)
	cmd.Dir = d.cwd
	cmd.SysProcAttr = &syscall.SysProcAttr{Pdeathsig: syscall.SIGKILL} // dies with the helper
	stderr, err := cmd.StderrPipe()
	if err != nil {
		return nil, nil, fmt.Errorf("stderr pipe: %w", err)
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return nil, nil, fmt.Errorf("stdout pipe: %w", err)
	}
	if err := cmd.Start(); err != nil {
		return nil, nil, fmt.Errorf("start nfqws2: %w", err)
	}
	exited = make(chan struct{})
	d.cmd, d.exited, d.tail = cmd, exited, nil
	ready, stdoutRead := dpirun.Ready(stdout)
	stderrRead := make(chan struct{})
	go func() {
		d.pump(stderr)
		close(stderrRead)
	}()
	go func() {
		// Wait closes the pipes: the last line, which says why, was lost at times.
		stdoutRead()
		<-stderrRead
		cmd.Wait() //nolint:errcheck
		close(exited)
	}()
	return exited, ready, nil
}

func (d *dpiEngineLinux) clear(gen int) {
	d.mu.Lock()
	if d.gen == gen {
		d.cmd, d.want = nil, false
	}
	d.mu.Unlock()
}

// giveUp stops trying, drops the nft table and tells the owner, if this is still
// the current run.
func (d *dpiEngineLinux) giveUp(gen int, why string) {
	d.mu.Lock()
	current := d.gen == gen
	if current {
		d.cmd, d.want = nil, false
		removeDPINft() // before a new start can put its own up
	}
	logf, onGiveUp := d.logf, d.onGiveUp
	d.mu.Unlock()
	if !current {
		return
	}
	if logf != nil {
		logf(api.LogLine{Src: "helper", Lvl: "error", Text: why})
	}
	if onGiveUp != nil {
		onGiveUp()
	}
}

// pump forwards nfqws2's output and keeps its last lines for a failed start.
func (d *dpiEngineLinux) pump(r io.Reader) {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 8<<10), 64<<10)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		d.mu.Lock()
		if len(d.tail) >= 10 {
			d.tail = d.tail[1:]
		}
		d.tail = append(d.tail, line)
		logf := d.logf
		d.mu.Unlock()
		if logf != nil {
			logf(api.LogLine{Src: "nfqws2", Lvl: engineLevel(line), Text: line})
		}
	}
	io.Copy(io.Discard, r) //nolint:errcheck // after a line too long to take
}

// lastLine is nfqws2's last output, or def, for a start-failure message.
func (d *dpiEngineLinux) lastLine(def string) string {
	d.mu.Lock()
	defer d.mu.Unlock()
	if len(d.tail) == 0 {
		return def
	}
	return d.tail[len(d.tail)-1]
}

// killProc ends a process and waits briefly for it to go — on the channel the
// launch goroutine closes when its Wait returns, never with a second Wait:
// that one blocks for as long as the process lives, and a process the kill
// could not reach (nfqws2 runs as another uid once it has dropped root, and a
// service without CAP_KILL cannot signal it) then held the stop, and with it
// the engine's owner, for good.
func killProc(cmd *exec.Cmd, exited chan struct{}) {
	if cmd == nil || cmd.Process == nil {
		return
	}
	if err := cmd.Process.Kill(); err != nil && !errors.Is(err, os.ErrProcessDone) {
		log.Printf("could not kill nfqws2 %d: %v", cmd.Process.Pid, err)
	}
	if exited == nil {
		return
	}
	select {
	case <-exited:
	case <-time.After(10 * time.Second):
		log.Printf("nfqws2 %d did not exit within 10s of being killed", cmd.Process.Pid)
	}
}

// ensureNfqueueModule loads nfnetlink_queue so nfqws2 can bind its nfqueue. It
// matches zapret's own init scripts, which modprobe it before starting the
// engine. Best-effort on purpose: modprobe exits 0 when the feature is built
// into the kernel (so this is safe to call unconditionally), and on a kernel
// that genuinely lacks it the authority is nfqws2's own bind, which fails inside
// the startup window and is reported with its real message — so a modprobe error
// here is only logged, not fatal.
//
// Under the packaged unit the service cannot load modules at all
// (ProtectKernelModules hides /lib/modules); its ExecStartPre loads this one
// with full rights before the service starts. So a module that is already
// there is left alone — modprobe from inside the sandbox would fail and warn
// about nothing.
func ensureNfqueueModule(logf func(api.LogLine)) {
	if _, err := os.Stat("/sys/module/nfnetlink_queue"); err == nil {
		return
	}
	out, err := exec.Command("modprobe", "nfnetlink_queue").CombinedOutput()
	if err != nil && logf != nil {
		logf(api.LogLine{Src: "helper", Lvl: "warn", Text: fmt.Sprintf(
			"could not load the nfnetlink_queue module (%v); nfqws2 may fail to bind its queue: %s",
			err, strings.TrimSpace(string(out)))})
	}
}
