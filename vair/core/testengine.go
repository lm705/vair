package core

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"time"
	"vair/internal/dpi"
	"vair/internal/enginecfg"
	"vair/internal/link"
	"vair/internal/osutil"
)

// A test's own engine: started for one PING, SPEED or IP check of a
// configuration, and gone with it.

func withXray(n *link.Node, ttl time.Duration, fn func(httpPort int, tr *http.Transport) error) error {
	// Through the accessor, not off the struct: a probe runs on its own
	// goroutine, ten of them at a time, and is the one reader of these paths
	// that does NOT hold state.mu — every other reader is inside a connect
	// path, which is called with the lock already held.
	xrayBin, _ := engineBins()
	httpPort, err := findFreePort()
	if err != nil {
		return fmt.Errorf("no free port")
	}
	cfg := dialOptions().XrayTest(n, httpPort)
	if cfg == nil {
		return fmt.Errorf("xray: unsupported protocol %s", n.Kind)
	}
	traceTest := logTestsEnabled()
	if traceTest {
		// Full diagnostics for this probe: force info level and re-enable the
		// access log so failure reasons (dial timeouts, TLS handshake errors,
		// …) show in the panel regardless of the global Verbose setting.
		cfg["log"] = map[string]interface{}{"loglevel": "info"}
	}
	tmpPath, err := writeTempJSON(cfg, "xray-test")
	if err != nil {
		return fmt.Errorf("config: %w", err)
	}
	defer os.Remove(tmpPath)
	ctx, cancel := context.WithTimeout(context.Background(), ttl)
	defer cancel()
	cmd := exec.CommandContext(ctx, xrayBin, "run", "-c", tmpPath)
	// Both streams into one capped buffer: xray says why it stopped ("Failed
	// to start: …") on stdout, and its stderr is then empty — with stdout
	// discarded, all a failed test showed was "exit status 23".
	out := newEngineOutput()
	if traceTest {
		// Also tee both into the panel.
		label := nodeLogLabel(n)
		cmd.Stdout = io.MultiWriter(out, &lineSink{engine: "xray", name: label})
		cmd.Stderr = io.MultiWriter(out, &lineSink{engine: "xray", name: label})
	} else {
		cmd.Stdout, cmd.Stderr = out, out
	}
	osutil.PrepareProc(cmd)
	if err = cmd.Start(); err != nil {
		return fmt.Errorf("xray start: %w", err)
	}
	tieToVair(cmd)
	trackProc(cmd.Process)
	defer func() {
		cmd.Process.Kill() //nolint:errcheck
		untrackProc(cmd.Process)
	}()

	exitCh := make(chan error, 1)
	go func() { exitCh <- cmd.Wait() }()
	portResult := make(chan bool, 1)
	go func() {
		portResult <- waitForPort(httpPort, time.Now().Add(xrayStartupTimeout))
	}()
	select {
	case exitErr := <-exitCh:
		// cmd.Wait has returned, so the output is all in.
		errMsg := engineFailure(out.String())
		if errMsg == "" {
			if exitErr != nil {
				errMsg = exitErr.Error()
			} else {
				errMsg = "exited unexpectedly"
			}
		}
		return fmt.Errorf("%s", engineErrorText("xray", errMsg))
	case ready := <-portResult:
		if !ready {
			return fmt.Errorf("xray: port not ready after %s", xrayStartupTimeout)
		}
	}
	return fn(httpPort, makeSharedTransport(httpPort, "", ""))
}

// withSingbox is the sing-box mirror of withXray: it spins up a throwaway
// sing-box process exposing a local HTTP proxy on a free port, waits for the
// port to open, then hands a ready *http.Transport to fn for the duration of
// ttl. Used by the ping/speed runners for UDP-family nodes (Hysteria2/TUIC)
// that xray can't dial. Same lifecycle contract as withXray — process is
// killed and PID untracked on return regardless of outcome.
func withSingbox(n *link.Node, ttl time.Duration, fn func(httpPort int, tr *http.Transport) error) error {
	// Same as withXray: a probe is the reader that holds no lock.
	_, singboxBin := engineBins()
	if singboxBin == "" {
		return fmt.Errorf("sing-box not found (pass its path as 2nd arg)")
	}
	httpPort, err := findFreePort()
	if err != nil {
		return fmt.Errorf("no free port")
	}
	cfg := dialOptions().SingboxTest(n, httpPort)
	if cfg == nil {
		return fmt.Errorf("sing-box: unsupported protocol %s", n.Kind)
	}
	traceTest := logTestsEnabled()
	if traceTest {
		// Full diagnostics: force info level so failure reasons appear.
		cfg["log"] = map[string]interface{}{"level": "info", "timestamp": true}
	}
	tmpPath, err := writeTempJSON(cfg, "singbox-test")
	if err != nil {
		return fmt.Errorf("config: %w", err)
	}
	defer os.Remove(tmpPath)
	ctx, cancel := context.WithTimeout(context.Background(), ttl)
	defer cancel()
	// --disable-color: sing-box colours its level words even into a pipe.
	cmd := exec.CommandContext(ctx, singboxBin, "run", "--disable-color", "-c", tmpPath)
	// sing-box logs to stderr; both streams go into the buffer the reason is
	// read from, as for xray.
	out := newEngineOutput()
	if traceTest {
		label := nodeLogLabel(n)
		cmd.Stdout = io.MultiWriter(out, &lineSink{engine: "singbox", name: label})
		cmd.Stderr = io.MultiWriter(out, &lineSink{engine: "singbox", name: label})
	} else {
		cmd.Stdout, cmd.Stderr = out, out
	}
	osutil.PrepareProc(cmd)
	if err = cmd.Start(); err != nil {
		return fmt.Errorf("sing-box start: %w", err)
	}
	tieToVair(cmd)
	trackProc(cmd.Process)
	defer func() {
		cmd.Process.Kill() //nolint:errcheck
		untrackProc(cmd.Process)
	}()

	exitCh := make(chan error, 1)
	go func() { exitCh <- cmd.Wait() }()
	portResult := make(chan bool, 1)
	go func() {
		portResult <- waitForPort(httpPort, time.Now().Add(singboxStartupTimeout))
	}()
	select {
	case exitErr := <-exitCh:
		errMsg := engineFailure(out.String())
		if errMsg == "" {
			if exitErr != nil {
				errMsg = exitErr.Error()
			} else {
				errMsg = "exited unexpectedly"
			}
		}
		return fmt.Errorf("sing-box: %s", errMsg)
	case ready := <-portResult:
		if !ready {
			return fmt.Errorf("sing-box: port not ready after %s", singboxStartupTimeout)
		}
	}
	return fn(httpPort, makeSharedTransport(httpPort, "", ""))
}

// withEngine dispatches a throwaway-proxy probe to the right backend based on
// the node's protocol: xray for the TCP-family, sing-box for the UDP-family.
// Ping/speed runners call this instead of withXray directly so a mixed list
// (VLESS + Hysteria2 + …) just works without per-call-site branching.
func withEngine(n *link.Node, ttl time.Duration, fn func(httpPort int, tr *http.Transport) error) error {
	// The server's name is asked the way a connection asks it — the bootstrap
	// server, over DNS over HTTPS (lookupServerIP) — and not left to the engine,
	// which hands it to the system's DNS client: with no connection, or in
	// proxy mode, that is the provider's resolver, in the clear, once for every
	// server a PING ALL or an AUTO sweep touches. The test itself still goes
	// straight to the server; that is what it measures.
	if err := preResolveHost(n); err != nil {
		return err
	}
	// With the VPN servers' bypass on, the engine has to know this server
	// before the test's handshake goes out (dpi.EnsureServer).
	dpi.EnsureServer(n)
	if enginecfg.EngineForNode(n) == "singbox" {
		return withSingbox(n, ttl, fn)
	}
	return withXray(n, ttl, fn)
}
