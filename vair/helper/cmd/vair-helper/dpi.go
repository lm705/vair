package main

import "vair/helper/dpirun"

// The DPI engine's runtime — the bundle store, the plan of a start, the TCP
// timestamp guard and, on Windows, the winws2 supervisor and the start sequence
// — lives in vair/helper/dpirun, shared with the portable Windows app, which
// runs the engine itself. These names are the helper's view of it; the Linux
// engine (dpi_linux.go) implements the same Runner.

type dpiRunner = dpirun.Runner

// dpiStartupWait and dpiRestartBackoff: see dpirun.
var (
	dpiStartupWait    = dpirun.StartupWait
	dpiRestartBackoff = dpirun.RestartBackoff
)
