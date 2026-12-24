//go:build windows

package dpirun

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
	"time"

	"vair/helper/api"
	"vair/helper/winsys"
)

// The DPI-bypass engine on Windows: winws2, run from the active bundle,
// supervised so a crash is restarted rather than left dead, and torn down with
// the connection that started it. winws2 is held in a kill-on-close job with
// whoever runs it — the service, or the portable app — so it cannot outlive
// them.
//
// Nothing here decides whether a recipe works — that is the preset's doing and
// the beta's to judge. This is the plumbing: start, supervise, stop, and the
// bundle store that keeps the active set, the previous one for a rollback, and
// a staging area for an unpack in progress.

// StartupWait, RestartBackoff and the Runner interface are shared with the Linux
// engine — see engine.go.

// WinwsEngine runs and supervises winws2.
type WinwsEngine struct {
	Path string // winws2.exe, fixed by the install

	mu        sync.Mutex
	cmd       *exec.Cmd
	exited    chan struct{} // closed when cmd exits
	cwd       string        // the active bundle directory, winws2's working directory
	args      []string
	preset    string
	logf      func(api.LogLine)
	onGiveUp  func()
	tail      []string
	startedAt time.Time
	want      bool // true between start and stop: the engine should be up
	gen       int  // identifies a run; a superseded supervisor sees it change and exits
}

func (d *WinwsEngine) Status() api.DPIState {
	d.mu.Lock()
	defer d.mu.Unlock()
	st := api.DPIState{Running: d.want && d.cmd != nil, Preset: d.preset}
	if d.cmd != nil && d.cmd.Process != nil {
		st.PID = d.cmd.Process.Pid
	}
	return st
}

// Start launches winws2 and returns once it has either stayed up for the
// startup window or failed within it. onGiveUp is called later if supervision
// exhausts its restarts.
func (d *WinwsEngine) Start(cwd string, args []string, preset string, logf func(api.LogLine), onGiveUp func()) error {
	d.mu.Lock()
	if d.want {
		d.mu.Unlock()
		return errors.New("the DPI engine is already running")
	}
	if st, err := os.Stat(d.Path); err != nil || st.IsDir() {
		d.mu.Unlock()
		return fmt.Errorf("winws2 is not at %s — reinstall Vair", d.Path)
	}
	d.want = true
	d.gen++
	gen := d.gen
	d.cwd, d.args, d.preset, d.logf, d.onGiveUp = cwd, args, preset, logf, onGiveUp
	d.mu.Unlock()

	first := make(chan error, 1)
	go d.supervise(gen, first)
	return <-first
}

// Stop ends winws2 and the supervision loop.
func (d *WinwsEngine) Stop() {
	d.mu.Lock()
	d.want = false
	d.gen++ // any running supervisor is now stale
	cmd, exited := d.cmd, d.exited
	d.cmd, d.preset = nil, ""
	d.mu.Unlock()
	kill(cmd, exited)
}

// supervise runs one winws2 after another: launch, wait for exit, and unless a
// stop was asked, restart with backoff until the backoff list is spent. The
// first launch reports success or failure through first; later restarts do not.
func (d *WinwsEngine) supervise(gen int, first chan error) {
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
			if errors.Is(err, errStaleRun) {
				report(nil)
				return
			}
			if first != nil {
				report(err)
				return
			}
			d.giveUp(gen, "winws2 could not be restarted: "+err.Error())
			return
		}

		if Settled(exited, ready) {
			attempt = 0 // a run that lasted the window is healthy
			report(nil)
			<-exited // now wait for the real exit
		} else if first != nil {
			report(errors.New(d.lastLine("winws2 stopped at startup")))
			d.clear(gen)
			return
		}
		// A restart that ended at once still counts as an attempt below.

		d.mu.Lock()
		stale := d.gen != gen || !d.want
		d.mu.Unlock()
		if stale {
			return // stop asked, or a newer run took over
		}

		d.logf(api.LogLine{Src: "helper", Lvl: "warn", Text: "the DPI engine exited on its own"})
		if attempt >= len(RestartBackoff) {
			d.giveUp(gen, "the DPI engine kept exiting and was not restarted again")
			return
		}
		time.Sleep(RestartBackoff[attempt])
		attempt++
	}
}

// launch starts one winws2, under the job so it dies with its owner.
func (d *WinwsEngine) launch(gen int) (exited chan struct{}, ready <-chan struct{}, err error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.gen != gen || !d.want {
		return nil, nil, errStaleRun
	}
	cmd := exec.Command(d.Path, d.args...)
	cmd.Dir = d.cwd
	winsys.Hide(cmd)
	stderr, err := cmd.StderrPipe()
	if err != nil {
		return nil, nil, fmt.Errorf("stderr pipe: %w", err)
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return nil, nil, fmt.Errorf("stdout pipe: %w", err)
	}
	if err := cmd.Start(); err != nil {
		return nil, nil, fmt.Errorf("start winws2: %w", err)
	}
	if err := winsys.TieToOwner(cmd.Process.Pid); err != nil {
		log.Printf("winws2 %d not tied to its owner: %v", cmd.Process.Pid, err)
	}
	exited = make(chan struct{})
	d.cmd, d.exited, d.startedAt, d.tail = cmd, exited, time.Now(), nil
	ready, stdoutRead := Ready(stdout)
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

// clear drops the handle when the run is still the current one.
func (d *WinwsEngine) clear(gen int) {
	d.mu.Lock()
	if d.gen == gen {
		d.cmd, d.want = nil, false
	}
	d.mu.Unlock()
}

// giveUp stops trying and tells the owner, if this is still the current run.
func (d *WinwsEngine) giveUp(gen int, why string) {
	d.mu.Lock()
	current := d.gen == gen
	if current {
		d.cmd, d.want = nil, false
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

// pump forwards winws2's output and keeps its last lines for a failed start.
func (d *WinwsEngine) pump(r io.Reader) {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 8<<10), 64<<10)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		d.mu.Lock()
		d.tail = append(d.tail, line)
		if len(d.tail) > 8 {
			d.tail = d.tail[len(d.tail)-8:]
		}
		logf := d.logf
		d.mu.Unlock()
		if logf != nil {
			logf(api.LogLine{Src: "winws2", Lvl: LogLevel(line), Text: line})
		}
	}
	io.Copy(io.Discard, r) //nolint:errcheck // after a line too long to take
}

// lastLine is winws2's last non-empty output, or def, trimmed for a message.
func (d *WinwsEngine) lastLine(def string) string {
	d.mu.Lock()
	defer d.mu.Unlock()
	why := def
	for i := len(d.tail) - 1; i >= 0; i-- {
		if strings.TrimSpace(d.tail[i]) != "" {
			why = d.tail[i]
			break
		}
	}
	if len(why) > 200 {
		why = "..." + why[len(why)-200:]
	}
	return why
}

// kill terminates a process and waits briefly for it to be gone.
func kill(cmd *exec.Cmd, exited chan struct{}) {
	if cmd == nil || cmd.Process == nil {
		return
	}
	cmd.Process.Kill() //nolint:errcheck
	if exited == nil {
		return
	}
	select {
	case <-exited:
	case <-time.After(10 * time.Second):
		log.Printf("winws2 %d did not exit within 10s of being killed", cmd.Process.Pid)
	}
}

var errStaleRun = errors.New("run superseded")
