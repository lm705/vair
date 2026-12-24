// Command port-flowseal translates Flowseal's zapret-discord-youtube strategies
// (zapret1 .bat files) into zapret2 presets for Vair's DPI bundle, with the
// fake payload files they use and the license they come under.
//
// Usage, from vair/ (the Flowseal checkout is data: it is read, never run):
//
//	go run ./scripts/port-flowseal -src <flowseal checkout> -rev <commit>
//
// It writes bundle/src/presets/flowseal/*.txt, bundle/src/bin/flowseal/*.bin
// and bundle/src/licenses/flowseal.txt, and puts the presets into
// bundle/src/bundle.json (replacing the "fs-" entries it wrote before). Then
// bump the bundle version, build and sign it as usual (scripts/build-bundle,
// scripts/sign-manifest).
package main

import (
	"bytes"
	"flag"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"vair/helper/zapret"
	"vair/scripts/internal/bundlespec"
)

func main() {
	src := flag.String("src", "", "Flowseal checkout (the folder with general*.bat, bin/ and lists/)")
	out := flag.String("out", "bundle/src", "bundle source directory to write into")
	rev := flag.String("rev", "", "the Flowseal commit being ported, for the preset headers")
	flag.Parse()
	if *src == "" || *rev == "" {
		fmt.Fprintln(os.Stderr, "port-flowseal: -src and -rev are required")
		os.Exit(2)
	}
	if err := run(*src, *out, *rev); err != nil {
		fmt.Fprintln(os.Stderr, "port-flowseal:", err)
		os.Exit(1)
	}
}

func run(src, out, rev string) error {
	blobs, data, err := loadBlobs(filepath.Join(src, "bin"))
	if err != nil {
		return err
	}
	bats, err := filepath.Glob(filepath.Join(src, "general*.bat"))
	if err != nil {
		return err
	}
	if len(bats) == 0 {
		return fmt.Errorf("%s has no general*.bat: it is not a Flowseal checkout", src)
	}
	type made struct {
		meta batMeta
		port *Port
	}
	var all []made
	var skipped []string
	for _, f := range bats {
		meta, ok := parseBatName(filepath.Base(f))
		if !ok {
			return fmt.Errorf("%s: an unexpected file name", filepath.Base(f))
		}
		raw, err := os.ReadFile(f)
		if err != nil {
			return err
		}
		p, err := PortBat(string(raw), meta.title, "@"+rev, blobs)
		if err != nil {
			skipped = append(skipped, fmt.Sprintf("%s: %v", filepath.Base(f), err))
			continue
		}
		// Each preset passes the gate the helper runs, before anything is written.
		if _, err := zapret.PresetSections([]byte(p.Text)); err != nil {
			return fmt.Errorf("%s: %w", meta.id, err)
		}
		if err := zapret.CheckBlobRefs([]byte(p.Text)); err != nil {
			return fmt.Errorf("%s: %w", meta.id, err)
		}
		all = append(all, made{meta, p})
	}
	sort.Slice(all, func(i, j int) bool { return all[i].meta.less(all[j].meta) })

	if len(all) == 0 {
		return fmt.Errorf("none of the %d strategies could be ported: %s", len(bats), strings.Join(skipped, "; "))
	}

	o := bundlespec.NewOutput(out, "presets/flowseal", "bin/flowseal")
	used := map[string]bool{}
	var entries []zapret.Preset
	for _, m := range all {
		if err := o.Add("presets/flowseal/"+m.meta.file, []byte(m.port.Text)); err != nil {
			return err
		}
		for _, f := range m.port.Files {
			used[f] = true
			if err := o.Add("bin/flowseal/"+f, data[f]); err != nil {
				return err
			}
		}
		entries = append(entries, zapret.Preset{
			ID:    m.meta.id,
			Name:  map[string]string{"en": m.meta.title, "ru": m.meta.title},
			File:  "presets/flowseal/" + m.meta.file,
			Group: "flowseal",
		})
	}
	lic, err := os.ReadFile(filepath.Join(src, "LICENSE.txt"))
	if err != nil {
		return err
	}
	if !bytes.Contains(lic, []byte("MIT License")) {
		return fmt.Errorf("LICENSE.txt is no longer the MIT license; check the terms before porting")
	}
	if err := o.Add("licenses/flowseal.txt", bundlespec.Text(lic)); err != nil {
		return err
	}
	// Flowseal's full IP list (its ipset-all.txt is a placeholder until the user
	// switches the list on, which swaps in the .backup) and the sites it keeps
	// out of its address rules, for the "#@ipset" sections.
	nets, err := readIPList(filepath.Join(src, "lists", "ipset-all.txt.backup"))
	if err != nil {
		return err
	}
	if err := o.Add("lists/flowseal-ipset.txt", []byte(strings.Join(nets, "\n")+"\n")); err != nil {
		return err
	}
	excl, err := os.ReadFile(filepath.Join(src, "lists", "list-exclude.txt"))
	if err != nil {
		return err
	}
	exDomains := zapret.ParseHostlist(excl)
	if err := o.Add("lists/flowseal-exclude.txt", []byte(strings.Join(exDomains, "\n")+"\n")); err != nil {
		return err
	}
	ipset := zapret.DomSet{
		ID:   "fs-ipset",
		Name: map[string]string{"en": "Flowseal IP list (Cloudflare, Discord, games…)", "ru": "IP-список Flowseal (Cloudflare, Discord, игры…)"},
		File: "lists/flowseal-ipset.txt",
	}
	fmt.Printf("IP list: %d networks; exclusions: %d sites\n", len(nets), len(exDomains))

	spec, err := bundlespec.Read(filepath.Join(out, "bundle.json"))
	if err != nil {
		return err
	}
	// What this tool wrote before is replaced; the other presets, the services and
	// the VPN strategies stay as they are.
	spec.Presets = bundlespec.ReplacePresets(spec.Presets, "fs-", entries)
	spec.Subnets = bundlespec.ReplaceSets(spec.Subnets, "fs-", []zapret.DomSet{ipset})
	spec.AddFile("licenses/flowseal.txt")
	if err := o.Write(spec); err != nil {
		return err
	}

	fmt.Printf("ported %d strategies, %d fake files\n", len(all), len(used))
	for _, m := range all {
		fmt.Printf("  %-24s %s\n", m.meta.id, m.meta.file)
		for _, n := range m.port.Notes {
			if !strings.Contains(n, "not ported") {
				fmt.Printf("      note: %s\n", n)
			}
		}
	}
	for _, s := range skipped {
		fmt.Printf("  skipped %s\n", s)
	}
	return nil
}

// loadBlobs reads Flowseal's fake payload files and sorts them by what they
// hold. They are data sent as decoy packets, never executed; still, a file that
// is not what a strategy takes it for would make a broken preset, so each one's
// shape is checked.
func loadBlobs(dir string) (*Blobs, map[string][]byte, error) {
	files, err := filepath.Glob(filepath.Join(dir, "*.bin"))
	if err != nil {
		return nil, nil, err
	}
	b := &Blobs{Kind: map[string]string{}}
	data := map[string][]byte{}
	for _, f := range files {
		base := filepath.Base(f)
		d, err := bundlespec.ReadFake(dir, base)
		if err != nil {
			return nil, nil, err
		}
		b.Kind[base] = blobKind(d)
		data[base] = d
	}
	return b, data, nil
}

// blobKind tells a TLS ClientHello record, a QUIC long-header packet and a STUN
// message apart from other data.
func blobKind(d []byte) string {
	switch {
	case len(d) > 9 && d[0] == 0x16 && d[1] == 0x03 && d[5] == 0x01 &&
		int(d[3])<<8|int(d[4]) <= len(d)-5:
		return "tls"
	case len(d) >= 20 && bytes.Equal(d[4:8], []byte{0x21, 0x12, 0xa4, 0x42}):
		return "stun"
	case len(d) >= 1200 && d[0]&0xc0 == 0xc0:
		return "quic"
	}
	return "data"
}

// batMeta is what a Flowseal file name says: "general (ALT3).bat" is variant
// ALT3 of the general strategy.
type batMeta struct {
	id, title, file string
	group, n        int
}

var batNameRE = regexp.MustCompile(`^general(?: \(([A-Z0-9 ]+)\))?\.bat$`)
var altRE = regexp.MustCompile(`^(.*?)\s*ALT(\d*)$`)

func parseBatName(name string) (batMeta, bool) {
	m := batNameRE.FindStringSubmatch(name)
	if m == nil {
		return batMeta{}, false
	}
	v := m[1]
	meta := batMeta{}
	base := v
	if a := altRE.FindStringSubmatch(v); a != nil {
		base = a[1]
		meta.n = 1
		if a[2] != "" {
			meta.n, _ = strconv.Atoi(a[2])
		}
	}
	meta.group = map[string]int{"": 0, "FAKE TLS AUTO": 2, "SIMPLE FAKE": 3, "EXP": 4}[base]
	if base == "" && meta.n > 0 {
		meta.group = 1 // ALT, ALT2…
	}
	if _, ok := map[string]bool{"": true, "FAKE TLS AUTO": true, "SIMPLE FAKE": true, "EXP": true}[base]; !ok {
		meta.group = 5
	}
	slug := "general"
	meta.title = "Flowseal · general"
	if v != "" {
		slug = strings.ToLower(strings.ReplaceAll(v, " ", "-"))
		meta.title = "Flowseal · " + v
	}
	meta.id = "fs-" + slug
	meta.file = slug + ".txt"
	return meta, true
}

func (a batMeta) less(b batMeta) bool {
	if a.group != b.group {
		return a.group < b.group
	}
	if a.n != b.n {
		return a.n < b.n
	}
	return a.id < b.id
}

// readIPList reads Flowseal's IP list: one network (a.b.c.d/n, or an address)
// per line. Every line must be one, as the engine reads it; a list with
// anything else is refused rather than half-shipped.
func readIPList(file string) ([]string, error) {
	raw, err := os.ReadFile(file)
	if err != nil {
		return nil, err
	}
	var out []string
	for i, line := range strings.Split(strings.ReplaceAll(string(raw), "\r\n", "\n"), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if _, err := netip.ParsePrefix(line); err != nil {
			if _, err := netip.ParseAddr(line); err != nil {
				return nil, fmt.Errorf("%s line %d: %q is not a network", filepath.Base(file), i+1, line)
			}
		}
		out = append(out, line)
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("%s has no networks", filepath.Base(file))
	}
	return out, nil
}
