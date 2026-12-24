// Package dpirun is the DPI-bypass engine's runtime, shared by everything that
// runs it: the helper service on Windows and Linux, and the portable Windows
// app, which runs winws2 itself when it has administrator rights. It holds the
// bundle store, the plan of a start (which preset, which sites), the TCP
// timestamp guard and, on Windows, the winws2 supervisor and the start sequence
// — the parts that must behave the same whoever runs the engine.
package dpirun

import (
	"bufio"
	"io"
	"regexp"
	"strings"
	"time"

	"vair/helper/api"
)

// StartupWait is how long an engine that does not say it is ready gets to fail
// before its start is called good — long enough for a bad preset or a
// driver/queue problem to surface.
const StartupWait = 4 * time.Second

// readyWait is what is left of that once the engine has said that packets come
// to it: only its scripts are loaded after that, and a bad one ends it at once.
// Every start waited the whole of StartupWait, and there is one for each
// connection to another VPN server and for each strategy the picker tries.
const readyWait = 700 * time.Millisecond

// readyLine is what winws2 and nfqws2 print when they start to receive packets.
var readyLine = regexp.MustCompile(`capture is started|setting copy_packet mode`)

// Ready reads what an engine prints on its standard output, to the end, and
// closes the channel at the line that says it is ready. Nothing else there is
// kept: what goes wrong is on the error output.
func Ready(r io.Reader) (ready <-chan struct{}, wait func()) {
	said, ended := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(ended)
		sc := bufio.NewScanner(r)
		for sc.Scan() {
			if readyLine.MatchString(sc.Text()) {
				close(said)
				break
			}
		}
		io.Copy(io.Discard, r) //nolint:errcheck // or the engine stops on a full pipe
	}()
	return said, func() { <-ended }
}

// Settled waits until a start can be called good. False: the engine ended first.
func Settled(exited, ready <-chan struct{}) bool {
	select {
	case <-exited:
		return false
	case <-time.After(StartupWait):
		return true
	case <-ready:
	}
	select {
	case <-exited:
		return false
	case <-time.After(readyWait):
		return true
	}
}

// RestartBackoff are the waits before each restart after an unexpected exit;
// after the last, the runner gives up and reports rather than spinning.
var RestartBackoff = []time.Duration{3 * time.Second, 30 * time.Second}

// Runner is the DPI engine behind an interface, so the request handling can be
// tested without starting the real one.
type Runner interface {
	Start(cwd string, args []string, preset string, logf func(api.LogLine), onGiveUp func()) error
	Stop()
	Status() api.DPIState
}

// LogLevel maps an engine's own prefix onto the app's log levels, as words:
// sing-box's DNS answers say "exchanged example.org NOERROR", which a substring
// test would file as an error.
func LogLevel(line string) string {
	switch {
	case levelWord(line, "FATAL") || levelWord(line, "ERROR"):
		return "error"
	case levelWord(line, "WARN"):
		return "warn"
	default:
		return "info"
	}
}

// levelWord reports whether word appears not as the tail of a longer one.
func levelWord(line, word string) bool {
	for i := 0; i+len(word) <= len(line); {
		j := strings.Index(line[i:], word)
		if j < 0 {
			return false
		}
		j += i
		if j == 0 || !isLetter(line[j-1]) {
			return true
		}
		i = j + 1
	}
	return false
}

func isLetter(c byte) bool { return c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' }
