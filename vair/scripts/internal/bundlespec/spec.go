// Package bundlespec reads and writes bundle.json — the human-written half of
// the DPI bundle — for the tools that port presets into it (port-flowseal,
// port-igareck). It is strict on reading: a key it does not know would be lost
// on writing, so it is an error. It writes the file the way it is written by
// hand: one entry per line, compact JSON with a space after ':' and ','.
package bundlespec

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"strconv"
	"strings"

	"vair/helper/zapret"
)

// Spec is bundle.json.
type Spec struct {
	Version   string          `json:"version"`
	MinVair   string          `json:"min_vair,omitempty"`
	LuaCompat int             `json:"lua_compat"`
	Presets   []zapret.Preset `json:"presets"`
	Services  []zapret.DomSet `json:"services"`
	Subnets   []zapret.DomSet `json:"subnets,omitempty"`
	VPN       []zapret.Preset `json:"vpn,omitempty"`
	Files     []string        `json:"files,omitempty"`
}

var known = []string{"version", "min_vair", "lua_compat", "presets", "services", "subnets", "vpn", "files"}

// Read parses path, refusing a key this package would not write back.
func Read(path string) (*Spec, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var top map[string]json.RawMessage
	if err := json.Unmarshal(raw, &top); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	for k := range top {
		if !Contains(known, k) {
			return nil, fmt.Errorf("%s has a key %q this tool does not know; it would be lost", path, k)
		}
	}
	var s Spec
	if err := json.Unmarshal(raw, &s); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return &s, nil
}

// Write writes s to path. The flags the builder takes from the files (a
// preset's Game and IPSet) are left out: they would only disagree with them.
func Write(path string, s *Spec) error {
	var b strings.Builder
	b.WriteString("{\n")
	first := true
	field := func(k, v string) {
		if !first {
			b.WriteString(",\n")
		}
		first = false
		b.WriteString("  " + strconv.Quote(k) + ": " + v)
	}
	list := func(items []string) string {
		if len(items) == 0 {
			return "[]"
		}
		return "[\n    " + strings.Join(items, ",\n    ") + "\n  ]"
	}
	presets := func(ps []zapret.Preset) string {
		var out []string
		for _, p := range ps {
			p.Game, p.IPSet = false, false
			out = append(out, Spaced(p))
		}
		return list(out)
	}
	sets := func(ds []zapret.DomSet) string {
		var out []string
		for _, d := range ds {
			out = append(out, Spaced(d))
		}
		return list(out)
	}
	field("version", strconv.Quote(s.Version))
	if s.MinVair != "" {
		field("min_vair", strconv.Quote(s.MinVair))
	}
	field("lua_compat", strconv.Itoa(s.LuaCompat))
	field("presets", presets(s.Presets))
	if len(s.Services) > 0 {
		field("services", sets(s.Services))
	}
	if len(s.Subnets) > 0 {
		field("subnets", sets(s.Subnets))
	}
	if len(s.VPN) > 0 {
		field("vpn", presets(s.VPN))
	}
	var fs []string
	for _, f := range s.Files {
		fs = append(fs, strconv.Quote(f))
	}
	field("files", list(fs))
	b.WriteString("\n}\n")
	return os.WriteFile(path, []byte(b.String()), 0o644)
}

// Spaced is compact JSON with a space after ':' and ',' and inside braces, the
// way bundle.json is written by hand.
func Spaced(v any) string {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.Encode(v) //nolint:errcheck — plain structs
	s := strings.TrimSpace(buf.String())
	var out strings.Builder
	in, esc := false, false
	for _, r := range s {
		if in {
			out.WriteRune(r)
			switch {
			case esc:
				esc = false
			case r == '\\':
				esc = true
			case r == '"':
				in = false
			}
			continue
		}
		switch r {
		case '"':
			in = true
			out.WriteRune(r)
		case '{':
			out.WriteString("{ ")
		case '}':
			out.WriteString(" }")
		case ':':
			out.WriteString(": ")
		case ',':
			out.WriteString(", ")
		default:
			out.WriteRune(r)
		}
	}
	return out.String()
}

// Contains reports whether xs has x.
func Contains(xs []string, x string) bool {
	for _, y := range xs {
		if y == x {
			return true
		}
	}
	return false
}
