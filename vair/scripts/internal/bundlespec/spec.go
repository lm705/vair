// Package bundlespec reads and writes bundle.json — the human-written half of
// the DPI bundle — for the builder (build-bundle) and for the tools that port
// presets into it (port-flowseal, port-igareck, port-zapretgui). It is strict on
// reading: a key it does not know is a typo that would do nothing, and would be
// lost on writing. It writes the file the way it is written by hand: one entry
// per line, compact JSON with a space after ':' and ','.
package bundlespec

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"slices"
	"strconv"
	"strings"

	"vair/helper/zapret"
)

// Spec is bundle.json: everything the manifest needs except the checksums, the
// archive's hash and its URL, which the builder fills in.
type Spec struct {
	Version   string          `json:"version"`
	MinVair   string          `json:"min_vair,omitempty"`
	LuaCompat int             `json:"lua_compat"`
	Presets   []zapret.Preset `json:"presets"`
	Services  []zapret.DomSet `json:"services"`
	Subnets   []zapret.DomSet `json:"subnets,omitempty"`
	// VPN are the strategies for the VPN servers' own handshake.
	VPN []zapret.Preset `json:"vpn,omitempty"`
	// Files are extra bundle-relative paths to carry that no preset or set names
	// — above all the Lua the service connects on every run (zapret.StandardLua).
	Files []string `json:"files,omitempty"`
}

// Read parses path, refusing a key it does not know, at any depth.
func Read(path string) (*Spec, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var s Spec
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&s); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, fmt.Errorf("%s has something after its closing brace", path)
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

// ReplacePresets puts with in the place of the entries whose ids start with
// prefix — the ones the same tool wrote before — or at the end when there are
// none. ReplaceSets does the same for the sets.
func ReplacePresets(list []zapret.Preset, prefix string, with []zapret.Preset) []zapret.Preset {
	return replace(list, with, func(p zapret.Preset) bool { return strings.HasPrefix(p.ID, prefix) })
}

func ReplaceSets(list []zapret.DomSet, prefix string, with []zapret.DomSet) []zapret.DomSet {
	return replace(list, with, func(s zapret.DomSet) bool { return strings.HasPrefix(s.ID, prefix) })
}

func replace[T any](list, with []T, old func(T) bool) []T {
	at := slices.IndexFunc(list, old)
	if at < 0 {
		at = len(list)
	}
	out := append(slices.Clone(list[:at]), with...)
	for _, e := range list[at:] {
		if !old(e) {
			out = append(out, e)
		}
	}
	return out
}

// AddFile lists a file that no preset or set names, once.
func (s *Spec) AddFile(rel string) {
	if !slices.Contains(s.Files, rel) {
		s.Files = append(s.Files, rel)
	}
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
