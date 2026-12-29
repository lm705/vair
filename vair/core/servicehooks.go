package core

import (
	"vair/helper/api"
	"vair/internal/dpi"
	"vair/internal/killswitch"
	"vair/internal/tunclient"
)

// What the Vair service's client (internal/tunclient) tells the program.
func init() {
	tunclient.Logf = vlog
	tunclient.HelperLine = func(src, level, text string) {
		if !lineForUser(src, []byte(text)) {
			return
		}
		// In TUN mode the engine belongs to the helper, so its socket is where
		// the output arrives — and the counters and the connections panel have
		// no other source on this path.
		if ruleStatsEnabled() || connectionsWatched() {
			noteEngineLine(src, text)
		}
		if engineLineWanted(src, []byte(text)) {
			logs.Add(src, level, text)
		}
	}
	tunclient.EngineStopped = func(h *tunclient.Client) { tunnelLost(h, "the tunnel engine stopped unexpectedly") }
	tunclient.ConnectionLost = func(h *tunclient.Client) {
		tunnelLost(h, "the connection to the Vair service was lost, and the tunnel stopped with it")
		killswitch.ServiceLost(h)
	}
	tunclient.DPIChanged = func(st api.DPIState) {
		if !st.Running {
			dpi.Recheck()
		}
	}
}
