package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"vair/helper/zapret"
)

// TestEngineDryRun hands every preset of an unpacked bundle to the engine
// itself with --dry-run, which checks the options and that the files they name
// exist, and captures nothing. It is what the gate cannot know: whether the
// engine takes a filter value or a range. Opt-in, because it needs the engine
// binary — winws2 on Windows (it asks for elevation even for a dry run), nfqws2
// on Linux (as root):
//
//	VAIR_ENGINE=<winws2.exe | nfqws2> VAIR_BUNDLE_DIR=<unpacked bundle.tar.gz>
//	VAIR_BUNDLE_MANIFEST=bundle/out/zapret.json
//	go test ./scripts/port-flowseal -run DryRun -v
func TestEngineDryRun(t *testing.T) {
	engine, dir, man := os.Getenv("VAIR_ENGINE"), os.Getenv("VAIR_BUNDLE_DIR"), os.Getenv("VAIR_BUNDLE_MANIFEST")
	if engine == "" || dir == "" || man == "" {
		t.Skip("set VAIR_ENGINE, VAIR_BUNDLE_DIR and VAIR_BUNDLE_MANIFEST to run the engine's dry run")
	}
	engine, _ = filepath.Abs(engine)
	raw, err := os.ReadFile(man)
	if err != nil {
		t.Fatal(err)
	}
	var m zapret.Manifest
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatal(err)
	}
	// The user's own list sits in the bundle folder for the run: the engine
	// checks its files as the unprivileged user it drops to, which cannot read a
	// private temp folder.
	own := filepath.Join(dir, "own-dryrun.txt")
	if err := os.WriteFile(own, []byte("example.org\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Remove(own) })
	full := zapret.Selection{Own: own, Game: true}
	for _, s := range m.Services {
		full.Services = append(full.Services, zapret.ServiceList{ID: s.ID, File: s.File})
	}
	fake := netip.MustParsePrefix("198.18.0.0/15")
	exclude := zapret.ExcludeFilter(fake, nil, []netip.Addr{netip.MustParseAddr("203.0.113.7")})
	for _, p := range m.Presets {
		data, err := os.ReadFile(filepath.Join(dir, filepath.FromSlash(p.File)))
		if err != nil {
			t.Fatal(err)
		}
		plan, err := zapret.PlanPreset(data, full)
		if err != nil {
			t.Errorf("%s: %v", p.ID, err)
			continue
		}
		var args []string
		if runtime.GOOS == "windows" {
			args, err = zapret.BuildWinwsArgs(zapret.Command{Plan: plan, Exclude: exclude})
		} else {
			args, err = zapret.BuildNfqwsArgs(zapret.NfqwsCommand{Plan: plan, QueueNum: 200})
		}
		if err != nil {
			t.Errorf("%s: %v", p.ID, err)
			continue
		}
		cmd := exec.Command(engine, append([]string{"--dry-run"}, args...)...)
		cmd.Dir = dir
		var out bytes.Buffer
		cmd.Stdout, cmd.Stderr = &out, &out
		if err := cmd.Run(); err != nil {
			t.Errorf("%s: --dry-run: %v\n%s", p.ID, err, out.String())
			continue
		}
		// --dry-run does not start Lua. With VAIR_ENGINE_START on Linux the engine
		// is also started for real for a few seconds: the Lua loads and every
		// --lua-desync function is looked up. No nftables rule feeds its queue, so
		// it sees no traffic. (Not on Windows, where winws2 would capture at once.)
		if os.Getenv("VAIR_ENGINE_START") != "" && runtime.GOOS == "linux" {
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			live := exec.CommandContext(ctx, engine, args...)
			live.Dir = dir
			var lout bytes.Buffer
			live.Stdout, live.Stderr = &lout, &lout
			err := live.Run()
			cancel()
			if ctx.Err() == nil {
				t.Errorf("%s: the engine exited at start: %v\n%s", p.ID, err, lout.String())
				continue
			}
		}
		t.Logf("%s: ok", p.ID)
	}
}
