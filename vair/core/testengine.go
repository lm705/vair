package core

import (
	"context"
	"errors"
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

// engineFault is a test that never got to the server: its engine did not start.
type engineFault struct{ error }

// withEngine runs an engine that carries n and hands use a transport through
// it. ttl is how long the engine lives at the most, and use's context with it;
// ctx ends all of it at once. An engineFault is about the engine, any other
// error about the server's name.
//
// The server's name is asked the way a connection asks it — the bootstrap
// server, over DNS over HTTPS (lookupServerIP) — and not left to the engine,
// which hands it to the system's DNS client: with no connection, or in proxy
// mode, that is the provider's resolver, in the clear, once for every server a
// PING ALL or an AUTO sweep touches. The test itself still goes straight to the
// server; that is what it measures.
func withEngine(ctx context.Context, n *link.Node, ttl time.Duration, use func(ctx context.Context, tr *http.Transport) error) error {
	if err := resolveServers(ctx, n); err != nil {
		return err
	}
	// With the VPN servers' bypass on, the engine has to know this server
	// before the test's handshake goes out (dpi.EnsureServer).
	dpi.EnsureServer(n)
	if err := ctx.Err(); err != nil {
		return err
	}
	if enginecfg.EngineForNode(n) == "singbox" {
		return withSingbox(ctx, n, ttl, use)
	}
	return withXray(ctx, n, ttl, use)
}

func withXray(ctx context.Context, n *link.Node, ttl time.Duration, use func(ctx context.Context, tr *http.Transport) error) error {
	bin, _ := engineBins()
	return testEngine{
		name: "xray", bin: bin, args: []string{"run", "-c"}, ready: xrayStartupTimeout,
		config: dialOptions().XrayTest,
		traced: map[string]interface{}{"loglevel": "info"},
	}.run(ctx, n, ttl, use)
}

func withSingbox(ctx context.Context, n *link.Node, ttl time.Duration, use func(ctx context.Context, tr *http.Transport) error) error {
	_, bin := engineBins()
	return testEngine{
		// --disable-color: sing-box colours its level words even into a pipe.
		name: "sing-box", bin: bin, args: []string{"run", "--disable-color", "-c"}, ready: singboxStartupTimeout,
		config: dialOptions().SingboxTest,
		traced: map[string]interface{}{"level": "info", "timestamp": true},
	}.run(ctx, n, ttl, use)
}

// testEngine is what the two engines differ in here.
type testEngine struct {
	name, bin string
	args      []string // before the configuration's path
	ready     time.Duration
	config    func(n *link.Node, httpPort int) map[string]interface{}
	traced    map[string]interface{} // its log block while the tests are logged
}

func (t testEngine) run(ctx context.Context, n *link.Node, ttl time.Duration, use func(ctx context.Context, tr *http.Transport) error) error {
	fault := func(format string, args ...interface{}) error {
		return engineFault{fmt.Errorf(format, args...)}
	}
	if t.bin == "" {
		return fault("%s not found", t.name)
	}
	port, err := findFreePort()
	if err != nil {
		return fault("no free port")
	}
	cfg := t.config(n, port)
	if cfg == nil {
		return fault("%s: unsupported protocol %s", t.name, n.Kind)
	}
	// Both streams into one capped buffer: xray says why it stopped ("Failed to
	// start: …") on stdout, sing-box on stderr.
	out := newEngineOutput()
	var sink io.Writer = out
	// With a certificate pin, in full as well: a refused certificate is told
	// from a dead server by xray's own line about it.
	pinned := t.name == "xray" && link.CertPinOf(n) != ""
	if pinned {
		cfg["log"] = t.traced
	}
	if logTestsEnabled() {
		// In full whatever the log level of the settings, and into the log
		// panel too: why a test failed is in the engine's own lines.
		cfg["log"] = t.traced
		engine := t.name
		if engine == "sing-box" {
			engine = "singbox"
		}
		sink = io.MultiWriter(out, &lineSink{engine: engine, name: nodeLogLabel(n)})
	}
	path, err := writeTempJSON(cfg, t.name+"-test")
	if err != nil {
		return fault("config: %w", err)
	}
	defer os.Remove(path)

	life, cancel := context.WithTimeout(ctx, ttl)
	defer cancel()
	cmd := exec.CommandContext(life, t.bin, append(t.args[:len(t.args):len(t.args)], path)...)
	cmd.Stdout, cmd.Stderr = sink, sink
	osutil.PrepareProc(cmd)
	if err := cmd.Start(); err != nil {
		return fault("%s start: %w", t.name, err)
	}
	tieToVair(cmd)
	trackProc(cmd.Process)
	defer func() {
		cmd.Process.Kill() //nolint:errcheck
		untrackProc(cmd.Process)
	}()

	gone := make(chan error, 1)
	go func() { gone <- cmd.Wait() }()
	listening := make(chan bool, 1)
	go func() { listening <- waitForPort(life, port, t.ready) }()
	select {
	case err := <-gone: // cmd.Wait has returned, so the output is all in
		if ctx.Err() != nil {
			return ctx.Err()
		}
		why := engineFailure(out.String())
		if why == "" {
			why = "exited unexpectedly"
			if err != nil {
				why = err.Error()
			}
		}
		return engineFault{errors.New(engineErrorText(t.name, why))}
	case up := <-listening:
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if !up {
			return fault("%s: port not ready after %s", t.name, t.ready)
		}
	}
	tr := makeSharedTransport(port, "", "")
	defer tr.CloseIdleConnections()
	err = use(life, tr)
	if pinned && ctx.Err() == nil {
		time.Sleep(50 * time.Millisecond) // the line may still be in the pipe
		if refusedByPin(out.String()) {
			return errOtherCertificate
		}
	}
	return err
}
