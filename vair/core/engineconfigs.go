package core

import (
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"sync"
	"time"

	"vair/internal/osutil"
	"vair/internal/report"
)

// The configurations the engines were last started with, for the diagnostics
// report, which rewrites them before they go in. In memory and nowhere else:
// they hold the servers' addresses and credentials, and a copy on disk stays
// there after the server is deleted from the program.
var engineConfigs = struct {
	sync.Mutex
	last map[string]report.EngineConfig
}{last: map[string]report.EngineConfig{}}

// noteEngineConfig remembers cfg as the last one under name.
func noteEngineConfig(name string, cfg any) {
	data, err := json.Marshal(cfg)
	if err != nil {
		return
	}
	engineConfigs.Lock()
	defer engineConfigs.Unlock()
	engineConfigs.last[name] = report.EngineConfig{Name: name, At: time.Now(), JSON: data}
}

// lastEngineConfigs are the remembered ones, by name.
func lastEngineConfigs() []report.EngineConfig {
	engineConfigs.Lock()
	defer engineConfigs.Unlock()
	out := make([]report.EngineConfig, 0, len(engineConfigs.last))
	for _, c := range engineConfigs.last {
		out = append(out, c)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

// leftoverConfig is the name of a file writeTempJSON makes, of the copies kept
// for the report before 3.1.1, of the sing-box log kept with them, or of the
// files that name a tunnel's server (tunnelShape).
var leftoverConfig = regexp.MustCompile(`^(?:[a-z][a-z0-9-]*-[0-9]+\.json|last-[a-z0-9-]+\.json|last-singbox\.log|vpn-(?:servers|no-quic)\.srs)$`)

// removeLeftoverConfigs deletes the engine configurations a run that ended
// without a teardown left behind, and what earlier versions kept. An engine
// reads its file once, at its start, so none is needed by a running one.
func removeLeftoverConfigs() {
	for _, dir := range []string{osutil.AppDir(), osutil.RuntimeDir(), osutil.VolatileDir()} {
		entries, _ := os.ReadDir(dir)
		for _, e := range entries {
			if e.Type().IsRegular() && leftoverConfig.MatchString(e.Name()) {
				os.Remove(filepath.Join(dir, e.Name())) //nolint:errcheck
			}
		}
	}
}
