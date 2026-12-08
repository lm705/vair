// Package dpirun is the DPI-bypass engine's runtime, shared by everything that
// runs it: the helper service on Windows and Linux, and the portable Windows
// app, which runs winws2 itself when it has administrator rights. It holds the
// bundle store, the plan of a start (which preset, which sites), the TCP
// timestamp guard and, on Windows, the winws2 supervisor and the start sequence
// — the parts that must behave the same whoever runs the engine.
package dpirun

import (
	"strings"
	"time"

	"vair/helper/api"
)

// StartupWait is how long the engine gets to fail before a start is called
// good — long enough for a bad preset or a driver/queue problem to surface,
// short enough that the app is not left waiting.
const StartupWait = 4 * time.Second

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
