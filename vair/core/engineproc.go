package core

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"strings"
	"sync"
	"time"

	"vair/internal/directudp"
	"vair/internal/osutil"
)

// engineProc is an engine of the connection that the program runs itself: the
// process, the file with its configuration, and the last lines it wrote. The
// engines of the tests are testengine.go's; the one the helper service runs is
// the service's.
type engineProc struct {
	name string // "xray" or "sing-box", as messages call it
	cmd  *exec.Cmd
	cfg  string
	gone chan struct{} // closed when it has ended and its last line is read

	mu   sync.Mutex
	tail []string
}

// startEngine writes cfg down and starts engine ("xray" or "singbox") with it.
// label names the file.
func startEngine(engine string, cfg map[string]interface{}, label string) (*engineProc, error) {
	return startEngineRead(engine, cfg, label, true)
}

// startServerEngine is startEngine for the one behind a tunnel. Which way a
// connection goes was decided before it, in the engine that has the adapter, and
// the connections panel and the rule counters read that one's log: this one would
// tell them of every connection a second time.
func startServerEngine(engine string, cfg map[string]interface{}, label string) (*engineProc, error) {
	return startEngineRead(engine, cfg, label, false)
}

func startEngineRead(engine string, cfg map[string]interface{}, label string, routes bool) (*engineProc, error) {
	p := &engineProc{name: "xray", gone: make(chan struct{})}
	state.mu.RLock()
	bin := state.xrayBin
	if engine == "singbox" {
		p.name, bin = "sing-box", state.singboxBin
	}
	state.mu.RUnlock()
	if bin == "" {
		return nil, fmt.Errorf("%s not found", p.name)
	}
	path, err := writeTempJSON(cfg, label)
	if err != nil {
		return nil, fmt.Errorf("%s config: %w", p.name, err)
	}
	p.cfg = path

	p.cmd = exec.Command(bin, "run", "-c", path)
	if engine == "xray" {
		// The routing names its databases by file (ext:geosite-ru-blocked.dat);
		// xray looks for them here.
		p.cmd.Env = append(os.Environ(), "XRAY_LOCATION_ASSET="+ruleSetRoot())
	}
	osutil.PrepareProc(p.cmd)
	// Both streams: xray logs to stdout and sing-box to stderr, and a runtime
	// error goes to stderr in either.
	stdout, err := p.cmd.StdoutPipe()
	if err != nil {
		os.Remove(path)
		return nil, fmt.Errorf("%s start: %w", p.name, err)
	}
	stderr, err := p.cmd.StderrPipe()
	if err != nil {
		os.Remove(path)
		return nil, fmt.Errorf("%s start: %w", p.name, err)
	}
	if err := p.cmd.Start(); err != nil {
		os.Remove(path)
		return nil, fmt.Errorf("%s start: %w", p.name, err)
	}
	tieToVair(p.cmd)

	keep := func(line string) {
		p.mu.Lock()
		defer p.mu.Unlock()
		p.tail = append(p.tail, line)
		if len(p.tail) > 20 {
			p.tail = append(p.tail[:0], p.tail[len(p.tail)-20:]...)
		}
	}
	var reading sync.WaitGroup
	for _, pipe := range []io.Reader{stdout, stderr} {
		reading.Add(1)
		go func() {
			defer reading.Done()
			pumpProcLog(engine, pipe, routes, keep)
		}()
	}
	go func() {
		// Read to the end first: Wait closes the pipes, and what an engine says
		// last is why it ended.
		reading.Wait()
		p.cmd.Wait() //nolint:errcheck // died says how it ended
		close(p.gone)
	}()
	return p, nil
}

// listening waits until the engine answers on each of ports: it opens them one
// after another. It returns the engine's own words when it ends instead, and
// gives up after within or with ctx.
func (p *engineProc) listening(ctx context.Context, within time.Duration, ports ...int) error {
	began, end := time.Now(), time.After(within)
	for {
		c, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", ports[0]), 200*time.Millisecond)
		if err == nil {
			c.Close()
		}
		select {
		case <-p.gone:
			// Also when something answered: another program has the port.
			return p.died()
		default:
		}
		if err == nil {
			if ports = ports[1:]; len(ports) > 0 {
				continue
			}
			p.dropConfig()
			return nil
		}
		select {
		case <-p.gone:
			return p.died()
		case <-ctx.Done():
			return ctx.Err()
		case <-end:
			return fmt.Errorf("%s: port not ready after %s", p.name, within)
		case <-time.After(min(max(time.Since(began)/10, 5*time.Millisecond), 80*time.Millisecond)):
		}
	}
}

// survives gives the engine d to fail in: a configuration it refuses, an
// adapter it cannot make.
func (p *engineProc) survives(d time.Duration) error {
	select {
	case <-p.gone:
		return p.died()
	case <-time.After(d):
		p.dropConfig()
		return nil
	}
}

// died is why an engine that has ended did.
func (p *engineProc) died() error {
	<-p.gone
	p.mu.Lock()
	why := engineFailure(strings.Join(p.tail, "\n"))
	p.mu.Unlock()
	if why == "" {
		why = "stopped"
		if st := p.cmd.ProcessState; st != nil {
			why += " (" + st.String() + ")"
		}
	}
	return errors.New(engineErrorText(p.name, why))
}

// dropConfig removes the configuration's file: it has the server's credentials
// in it, and an engine reads it once, at its start.
func (p *engineProc) dropConfig() {
	if p.cfg != "" {
		os.Remove(p.cfg) //nolint:errcheck
	}
}

// stop ends the engine and waits for it to be gone.
func (p *engineProc) stop() {
	if p.cmd != nil && p.cmd.Process != nil {
		// At once: an engine of ours holds no routes or adapter that would need
		// a farewell (wintun takes the adapter down with its last handle).
		p.cmd.Process.Kill() //nolint:errcheck
	}
	osutil.KillTree(p.cmd)
	p.dropConfig()
}

// sessionParts is what a connection that is up runs on, and what goes down with
// it.
type sessionParts struct {
	// legs is the server's part, which can change while the rest stays
	// (handOver).
	legs *legSwitch
	// tunnel is the sing-box that has the adapter, as the program's own process;
	// tunRemote is the same inside the privileged helper. A TUN session has one
	// of the two.
	tunnel    *engineProc
	tunRemote tunStopper
	// hopHTTPPort is the HTTP inbound of the engine behind the tunnel, 0 in proxy
	// mode. Nothing routes through it; the tunnel check uses it to ask the server
	// directly when the tunnel itself carries nothing (serverAnswersAround).
	hopHTTPPort int
	// counter tallies this session's bytes, made anew for each.
	counter *trafficCounter
	// fwdCancel closes the listeners of the counting forwarders (one in TUN
	// mode, HTTP and SOCKS in proxy mode).
	fwdCancel context.CancelFunc
	// directUDP is the tunnel's relay for the UDP that goes around the VPN.
	directUDP *directudp.Relay
	// openIPv6 ends the block that keeps IPv6 in while a tunnel of the program's
	// own engine is up (killswitch.BlockIPv6); nil where there is none.
	openIPv6 func()
}

// engines are the ones the session cannot do without that the program runs
// itself.
func (s sessionParts) engines() []*engineProc {
	var out []*engineProc
	if s.tunnel != nil {
		out = append(out, s.tunnel)
	}
	if s.legs != nil {
		s.legs.mu.Lock()
		out = append(out, s.legs.now.running()...)
		s.legs.mu.Unlock()
	}
	return out
}

// stop takes all of it down and returns when it is gone.
func (s sessionParts) stop() {
	// No new connections first. The relays in flight end with the engine.
	if s.fwdCancel != nil {
		s.fwdCancel()
	}
	if s.directUDP != nil {
		s.directUDP.Close()
	}
	if s.tunRemote != nil {
		stopRemoteTunnel(s.tunRemote)
	}
	var wg sync.WaitGroup
	if s.tunnel != nil {
		wg.Add(1)
		go func() {
			defer wg.Done()
			s.tunnel.stop()
		}()
	}
	if s.legs != nil {
		s.legs.close()
	}
	wg.Wait()
	if s.openIPv6 != nil {
		s.openIPv6()
	}
}
