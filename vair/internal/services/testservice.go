package services

import "vair/core"

// TestService runs ping/speed tests over the table tab. Per-config results arrive
// via the "entry_update" Wails event. An error is why a test did not start: the
// strategies for the VPN servers are being checked.
type TestService struct{}

// PingAll tests latency of the configs in the current view — filtered/sorted as
// on screen (call again to cancel). An empty filter + no proto = the whole tab.
func (t *TestService) PingAll(sort, filter string, proto []string) error {
	return core.PingAll(sort, filter, proto)
}

// SpeedAll tests download speed of the configs in the current view.
func (t *TestService) SpeedAll(sort, filter string, proto []string) error {
	return core.SpeedAll(sort, filter, proto)
}

// PingOne / SpeedOne test a single config (the per-row buttons); raw is the
// configuration the table showed at idx.
func (t *TestService) PingOne(idx int, raw string) error {
	return core.PingOne(idx, raw)
}
func (t *TestService) SpeedOne(idx int, raw string) error {
	return core.SpeedOne(idx, raw)
}

// ExitOne checks a single config's exit IP (the per-row IP button).
func (t *TestService) ExitOne(idx int, raw string) error {
	return core.ExitOne(idx, raw)
}

// ExitAll checks the exit IP of the configs in the current view (IP ALL);
// call again to stop.
func (t *TestService) ExitAll(sort, filter string, proto []string) error {
	return core.ExitAll(sort, filter, proto)
}

// PingSelected / SpeedSelected test a chosen set (the row context menu).
// raws are the selected configurations, index for index (see core.PingSelected).
func (t *TestService) PingSelected(idxs []int, raws []string) error {
	return core.PingSelected(idxs, raws)
}
func (t *TestService) SpeedSelected(idxs []int, raws []string) error {
	return core.SpeedSelected(idxs, raws)
}
func (t *TestService) ExitSelected(idxs []int, raws []string) error {
	return core.ExitSelected(idxs, raws)
}

// Cancel stops any running ping/speed test.
func (t *TestService) Cancel() { core.CancelTests() }

// Running reports whether a test is in progress.
func (t *TestService) Running() bool { return core.TestsRunning() }
