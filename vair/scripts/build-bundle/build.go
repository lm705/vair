// Command build-bundle assembles a signed-channel DPI bundle from a source
// directory: a bundle.json spec plus the preset, Lua and list files it names.
// It produces the manifest (zapret.json) and the gzip+tar archive the helper
// unpacks; signing is a separate step (scripts/sign-manifest over zapret.json
// with the bundle key), kept apart so the key never has to be in this tool.
//
// It imports vair/helper/zapret on purpose: every preset is run through the
// same gate the privileged helper uses, and every path is validated the same
// way, so a bundle that would be refused on a user's machine is refused here at
// build time instead.
package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"vair/helper/api"
	"vair/helper/zapret"
	"vair/scripts/internal/bundlespec"
)

// Build reads srcDir (a bundle.json and the files it names) and returns the
// manifest and the gzip+tar archive. archiveURL, when set, is recorded in the
// manifest for the signed channel; leave it empty for a bundle that ships
// embedded. The archive is deterministic: files in sorted order, fixed headers,
// so the same source produces the same bytes (and so the same signature).
func Build(srcDir, archiveURL string) (*zapret.Manifest, []byte, error) {
	sp, err := bundlespec.Read(filepath.Join(srcDir, "bundle.json"))
	if err != nil {
		return nil, nil, err
	}

	// Read every file the spec names, de-duplicated, with its path validated the
	// way the helper validates it. Order does not matter yet; it is sorted below.
	type bfile struct {
		rel  string
		data []byte
	}
	var files []bfile
	byRel := map[string][]byte{}
	add := func(file string) error {
		rel, err := zapret.BundleRel(file)
		if err != nil {
			return fmt.Errorf("%q: %w", file, err)
		}
		if _, ok := byRel[rel]; ok {
			return nil
		}
		data, err := os.ReadFile(filepath.Join(srcDir, filepath.FromSlash(rel)))
		if err != nil {
			return fmt.Errorf("read %q: %w", rel, err)
		}
		files = append(files, bfile{rel, data})
		byRel[rel] = data
		return nil
	}
	for _, p := range sp.Presets {
		if err := add(p.File); err != nil {
			return nil, nil, err
		}
	}
	for _, s := range sp.Services {
		if err := add(s.File); err != nil {
			return nil, nil, err
		}
	}
	for _, s := range sp.Subnets {
		if err := add(s.File); err != nil {
			return nil, nil, err
		}
	}
	for _, v := range sp.VPN {
		if err := add(v.File); err != nil {
			return nil, nil, err
		}
	}
	for _, f := range sp.Files {
		if err := add(f); err != nil {
			return nil, nil, err
		}
	}
	// The files a preset reads itself — fake payloads (--blob=name:@file) and
	// its exclusion lists (--hostlist-exclude, --ipset-exclude) — are bundle
	// files too: carried, hashed and verified like the rest, without having to
	// be listed by hand. One the archive lacked would fail the engine at start.
	for _, p := range append(append([]zapret.Preset{}, sp.Presets...), sp.VPN...) {
		rel, _ := zapret.BundleRel(p.File)
		for _, f := range presetFiles(byRel[rel]) {
			if err := add(f); err != nil {
				return nil, nil, fmt.Errorf("preset %q: %w", p.ID, err)
			}
		}
		// The lists of its "#@list"/"#@addr" sections: bundle files as well,
		// an "#@addr" one an IP list like an IP set.
		secs, err := zapret.PresetSections(byRel[rel])
		if err != nil {
			return nil, nil, fmt.Errorf("preset %q: %w", p.ID, err)
		}
		for _, sec := range secs {
			for _, f := range sec.Lists {
				if err := add(f); err != nil {
					return nil, nil, fmt.Errorf("preset %q: %w", p.ID, err)
				}
				check := checkHostList
				if sec.Addr {
					check = checkIPList
				}
				if err := check(byRel[f]); err != nil {
					return nil, nil, fmt.Errorf("preset %q: %s: %w", p.ID, f, err)
				}
			}
		}
	}
	// The engine reads an empty host list as no filter at all: the preset would
	// work on every site.
	for _, s := range sp.Services {
		rel, _ := zapret.BundleRel(s.File)
		if err := checkHostList(byRel[rel]); err != nil {
			return nil, nil, fmt.Errorf("service %q (%s): %w", s.ID, rel, err)
		}
	}
	// An IP set is read by the engine line by line as networks; anything else in
	// one is a broken set, refused here rather than on a user's machine.
	for _, set := range sp.Subnets {
		rel, _ := zapret.BundleRel(set.File)
		if err := checkIPList(byRel[rel]); err != nil {
			return nil, nil, fmt.Errorf("IP set %q (%s): %w", set.ID, rel, err)
		}
	}

	// The Lua the service connects on every run has to be in the bundle, or
	// winws2 fails to load it at launch — the one build-time check that catches
	// a bundle which stages fine but cannot start the engine.
	for _, lua := range zapret.StandardLua {
		if _, ok := byRel[lua]; !ok {
			return nil, nil, fmt.Errorf("the bundle is missing %q, which the service always loads (add it to \"files\" in bundle.json)", lua)
		}
	}

	// A bundle for another engine generation would be refused by the helper at
	// staging; refuse to build one.
	if sp.LuaCompat != zapret.EngineLuaCompat {
		return nil, nil, fmt.Errorf("bundle.json says lua_compat %d, the engine this build ships speaks %d", sp.LuaCompat, zapret.EngineLuaCompat)
	}

	// Every preset through the helper's own gate, at build time: each section,
	// the services its "#@sites" lines name (they must be this bundle's), the
	// blobs its strategies read, and the command line the service assembles
	// with every service chosen, the user's own domains and the game filter on —
	// and once with only the user's own domains, the choice every preset must
	// have a profile for. Whether a preset has a game section is the file's to
	// say, so the manifest's flag is taken from it, not from bundle.json where it
	// could disagree.
	for i, p := range sp.Presets {
		rel, _ := zapret.BundleRel(p.File)
		data := byRel[rel]
		fail := func(err error) error { return fmt.Errorf("preset %q (%s): %w", p.ID, rel, err) }
		ids, err := zapret.PresetServices(data)
		if err != nil {
			return nil, nil, fail(err)
		}
		for _, id := range ids {
			if _, ok := findService(sp.Services, id); !ok {
				return nil, nil, fail(fmt.Errorf("#@sites names %q, which is not a service of this bundle", id))
			}
		}
		if err := zapret.CheckBlobRefs(data); err != nil {
			return nil, nil, fail(err)
		}
		// The service loads lua/vair.lua only when the bundle has it; a preset
		// calling one of its functions in a bundle without it would start an
		// engine that fails on the first packet the profile takes.
		if fn := zapret.CallsVairLua(data); fn != "" {
			if _, ok := byRel[zapret.VairLua]; !ok {
				return nil, nil, fail(fmt.Errorf("calls %s, which is %s's, and the bundle lacks it (add it to \"files\")", fn, zapret.VairLua))
			}
		}
		sp.Presets[i].Game = zapret.HasGameSection(data)
		sp.Presets[i].IPSet = zapret.HasIPSetSection(data)
		full := zapret.Selection{Own: "lists/own.txt", Game: true}
		for _, s := range sp.Services {
			full.Services = append(full.Services, zapret.ServiceList{ID: s.ID, File: s.File})
		}
		for _, s := range sp.Subnets {
			full.Subnets = append(full.Subnets, zapret.ServiceList{ID: s.ID, File: s.File})
		}
		for _, sel := range []zapret.Selection{full, {Own: "lists/own.txt"}} {
			plan, err := zapret.PlanPreset(data, sel)
			if err != nil {
				return nil, nil, fail(err)
			}
			if _, err := zapret.BuildWinwsArgs(zapret.Command{Plan: plan}); err != nil {
				return nil, nil, fail(err)
			}
			if _, err := zapret.BuildNfqwsArgs(zapret.NfqwsCommand{Plan: plan, QueueNum: 200}); err != nil {
				return nil, nil, fail(err)
			}
		}
	}

	// Every VPN strategy through the same gate, and through the command line the
	// service builds with it: one profile, desync only, in front of a preset.
	if err := checkVPN(sp, byRel); err != nil {
		return nil, nil, err
	}

	sort.Slice(files, func(i, j int) bool { return files[i].rel < files[j].rel })

	// Archive and per-file sums together, so the manifest's Files map and the
	// bytes in the tar cannot drift apart.
	filesMap := make(map[string]string, len(files))
	var buf bytes.Buffer
	gz, err := gzip.NewWriterLevel(&buf, gzip.BestCompression)
	if err != nil {
		return nil, nil, err
	}
	tw := tar.NewWriter(gz)
	for _, f := range files {
		sum := sha256.Sum256(f.data)
		filesMap[f.rel] = hex.EncodeToString(sum[:])
		if err := tw.WriteHeader(&tar.Header{
			Name:     f.rel,
			Mode:     0o644,
			Size:     int64(len(f.data)),
			Typeflag: tar.TypeReg,
			ModTime:  time.Unix(0, 0).UTC(),
		}); err != nil {
			return nil, nil, err
		}
		if _, err := tw.Write(f.data); err != nil {
			return nil, nil, err
		}
	}
	if err := tw.Close(); err != nil {
		return nil, nil, err
	}
	if err := gz.Close(); err != nil {
		return nil, nil, err
	}
	archive := buf.Bytes()
	archiveSum := sha256.Sum256(archive)

	m := &zapret.Manifest{
		Version:    sp.Version,
		MinVair:    sp.MinVair,
		LuaCompat:  sp.LuaCompat,
		Archive:    hex.EncodeToString(archiveSum[:]),
		ArchiveURL: archiveURL,
		Presets:    sp.Presets,
		Services:   sp.Services,
		Subnets:    sp.Subnets,
		VPN:        sp.VPN,
		Files:      filesMap,
	}

	// Prove the helper would accept these bytes: the manifest through its own
	// gate, then the archive unpacked against it into a throwaway directory. This
	// runs the same per-file SHA and path checks the service runs, so a mismatch
	// is caught here, not there.
	if err := m.Check(); err != nil {
		return nil, nil, fmt.Errorf("self-check: %w", err)
	}
	tmp, err := os.MkdirTemp("", "bundle-check-")
	if err != nil {
		return nil, nil, err
	}
	defer os.RemoveAll(tmp)
	if err := m.VerifyArchive(archive); err != nil {
		return nil, nil, fmt.Errorf("self-check: %w", err)
	}
	if err := zapret.Unpack(archive, m, tmp); err != nil {
		return nil, nil, fmt.Errorf("self-check unpack: %w", err)
	}
	return m, archive, nil
}

// checkVPN gates the VPN strategies, each for its kind of server, and builds
// each into both engines' command lines, with servers of every kind and the
// first preset behind it.
func checkVPN(sp *bundlespec.Spec, byRel map[string][]byte) error {
	if len(sp.VPN) == 0 {
		return nil
	}
	targets, err := zapret.CleanVPNTargets([]api.DPIVPNTarget{
		{IP: "192.0.2.1", Port: 443, SNI: "vpn.example.com"},
		{IP: "192.0.2.2", Port: 8443},
		{IP: "192.0.2.3", Port: 443, Proto: api.VPNProtoQUIC, Ports: "20000-30000"},
		{IP: "192.0.2.4", Port: 51820, Proto: api.VPNProtoWireGuard},
	})
	if err != nil {
		return err
	}
	contents := zapret.SplitVPNTargets(targets)
	files := zapret.VPNFiles{NamedIPs: "/run/vpn-named-ip", Names: "/run/vpn-names", AnyIPs: "/run/vpn-ip", QUICIPs: "/run/vpn-quic-ip", WireGuardIPs: "/run/vpn-wg-ip"}
	var site zapret.Plan
	if len(sp.Presets) > 0 {
		rel, _ := zapret.BundleRel(sp.Presets[0].File)
		if p, err := zapret.PlanPreset(byRel[rel], zapret.Selection{Own: "lists/own.txt"}); err == nil {
			site = p
		}
	}
	for _, v := range sp.VPN {
		rel, _ := zapret.BundleRel(v.File)
		fail := func(err error) error { return fmt.Errorf("VPN strategy %q (%s): %w", v.ID, rel, err) }
		kind, err := zapret.VPNKind(v.Kind)
		if err != nil {
			return fail(err)
		}
		args, blobs, err := zapret.ParseVPNStrategy(byRel[rel], kind)
		if err != nil {
			return fail(err)
		}
		var s zapret.VPNStrategies
		switch kind {
		case api.VPNProtoQUIC:
			s.QUIC = args
		case api.VPNProtoWireGuard:
			s.WireGuard = args
		default:
			s.TLS = args
		}
		plan := zapret.Plan{Blobs: append(blobs, site.Blobs...), Groups: append(zapret.VPNGroups(s, contents, files), site.Groups...)}
		if _, err := zapret.BuildWinwsArgs(zapret.Command{Plan: plan}); err != nil {
			return fail(err)
		}
		if _, err := zapret.BuildNfqwsArgs(zapret.NfqwsCommand{Plan: plan, QueueNum: 200}); err != nil {
			return fail(err)
		}
	}
	return nil
}

// presetFiles lists the bundle files a preset reads itself: blobs
// (--blob=name:@file or name:+ofs@file) and exclusion lists. A preset that will
// not tokenise has none here; the gate below reports it.
func presetFiles(data []byte) []string {
	var out []string
	for _, line := range strings.Split(string(data), "\n") {
		for _, f := range strings.Fields(line) {
			f = strings.Trim(f, "\"'\r")
			if v, ok := strings.CutPrefix(f, "--blob="); ok {
				if _, rest, ok := strings.Cut(v, ":"); ok {
					if _, file, ok := strings.Cut(rest, "@"); ok && file != "" {
						out = append(out, file)
					}
				}
				continue
			}
			for _, opt := range []string{"--hostlist-exclude=", "--ipset-exclude="} {
				if v, ok := strings.CutPrefix(f, opt); ok && v != "" {
					out = append(out, v)
				}
			}
		}
	}
	return out
}

// checkIPList: every line a network or an address.
func checkIPList(data []byte) error {
	return checkList(data, "network", func(line string) bool {
		if _, err := netip.ParsePrefix(line); err == nil {
			return true
		}
		_, err := netip.ParseAddr(line)
		return err == nil
	})
}

// checkHostList: every line a bare host name, with "^" in front for that name
// alone. "*.example.com" is refused: the engine has no wildcards, the line would
// match nothing.
func checkHostList(data []byte) error {
	return checkList(data, "host name", func(line string) bool {
		name := strings.TrimPrefix(line, "^")
		clean, err := zapret.CleanDomain(name)
		return err == nil && clean == strings.ToLower(name)
	})
}

// checkList wants at least one line, and each to be what, comments and blank
// lines aside.
func checkList(data []byte, what string, ok func(string) bool) error {
	n := 0
	for i, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if !ok(line) {
			return fmt.Errorf("line %d: %q is not a %s", i+1, line, what)
		}
		n++
	}
	if n == 0 {
		return fmt.Errorf("it has no %ss", what)
	}
	return nil
}

func findService(sets []zapret.DomSet, id string) (zapret.DomSet, bool) {
	for _, s := range sets {
		if s.ID == id {
			return s, true
		}
	}
	return zapret.DomSet{}, false
}
