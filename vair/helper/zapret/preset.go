package zapret

import (
	"fmt"
	"strings"
)

// The preset gate. A preset is winws2's command-line format: whitespace- or
// shell-tokenised options, one profile after another, separated by --new. The
// bundle signature already proves the preset came from the project, so this is
// defence in depth, not the trust boundary — but a mistake in a signed preset
// must not be able to turn the SYSTEM engine into a file writer or an arbitrary
// command, so every option is checked against a fixed list and every file path
// is kept inside the bundle.
//
// What the gate deliberately refuses, even in a signed preset:
//   - @<file>, which makes winws2 read its whole command line from a file and
//     so skip this gate entirely;
//   - --debug, --wf-save, --hostlist-auto, --pidfile and --daemon, which write
//     files or detach;
//   - --writable and --chdir, which hand Lua a writable directory or move the
//     working directory;
//   - --user/--uid/--qnum/--fwmark and the other process- and queue-level
//     options, which are the service's to set, not a preset's;
//   - inline Lua in --lua-init: Lua must be a bundle file, so the manifest's
//     SHA-256 covers it.

// ParsePreset tokenises a preset and returns its arguments once every one has
// passed the gate. The returned slice is winws2 argv (without the leading
// program name); the service adds the standard Lua, the capture ports and its
// own interception excludes around it.
func ParsePreset(data []byte) ([]string, error) {
	toks, err := tokenizePreset(string(data))
	if err != nil {
		return nil, err
	}
	if len(toks) == 0 {
		return nil, fmt.Errorf("preset has no options")
	}
	for _, t := range toks {
		if err := checkOption(t); err != nil {
			return nil, err
		}
	}
	return toks, nil
}

// plainOptions take no value, or a value this gate does not need to constrain
// because it is not a path and not a process/queue control: profile structure,
// filters, the desync strategy itself, the WinDivert constructor's port and
// inline raw-filter options.
var plainOptions = set(
	"--new", "--skip", "--name", "--template", "--import", "--cookie",
	"--filter-l3", "--filter-tcp", "--filter-udp", "--filter-icmp",
	"--filter-ipp", "--filter-l7",
	"--ipset-ip", "--ipset-exclude-ip",
	"--hostlist-domains", "--hostlist-exclude-domains",
	"--payload", "--out-range", "--in-range", "--lua-desync",
	"--comment", "--ctrack-timeouts", "--ctrack-disable",
	"--payload-disable", "--reasm-disable",
	"--ipcache-lifetime", "--ipcache-hostname",
	"--wf-tcp-out", "--wf-udp-out", "--wf-tcp-in", "--wf-udp-in",
	"--wf-icmp-out", "--wf-icmp-in", "--wf-ipp-out", "--wf-ipp-in",
	"--wf-tcp-empty", "--wf-filter-lan",
)

// inlineFilterOptions are the raw-WinDivert-filter options, which take a filter
// expression — allowed, but inline only: "@file" would read the filter from a
// file, another way past the gate.
var inlineFilterOptions = set("--wf-raw-part", "--wf-raw-filter")

// pathOptions take a bundle file as their value; each has a validator for the
// exact shape of that value.
var pathOptions = map[string]func(string) error{
	"--hostlist":         wantBundleFile,
	"--hostlist-exclude": wantBundleFile,
	"--ipset":            wantBundleFile,
	"--ipset-exclude":    wantBundleFile,
	// --lua-init is the only way Lua enters, and it must be a bundle file so the
	// manifest covers it — inline Lua is refused.
	"--lua-init": wantAtBundleFile,
	// --blob is name:@file, name:+ofs@file or name:0xHEX.
	"--blob": wantBlob,
}

// checkOption passes one token. A token is "--opt" or "--opt=value"; the value
// (or its absence) is judged by which list the option is on.
func checkOption(tok string) error {
	if !strings.HasPrefix(tok, "--") {
		if strings.HasPrefix(tok, "@") {
			return fmt.Errorf("preset uses @file, which would read the command line from a file")
		}
		return fmt.Errorf("preset has a bare argument %q; every option must start with --", clip(tok))
	}
	name, value, hasValue := strings.Cut(tok, "=")
	if plainOptions[name] {
		return nil
	}
	if inlineFilterOptions[name] {
		if hasValue && strings.HasPrefix(value, "@") {
			return fmt.Errorf("%s must be an inline filter, not @file", name)
		}
		return nil
	}
	if v, ok := pathOptions[name]; ok {
		if !hasValue {
			return fmt.Errorf("%s needs a value", name)
		}
		if err := v(value); err != nil {
			return fmt.Errorf("%s: %w", name, err)
		}
		return nil
	}
	return fmt.Errorf("preset uses %s, which is not allowed", name)
}

// wantBundleFile: the value is a plain bundle-relative path.
func wantBundleFile(v string) error {
	_, err := BundleRel(v)
	return err
}

// wantAtBundleFile: the value is "@<bundle path>", never inline content.
func wantAtBundleFile(v string) error {
	if !strings.HasPrefix(v, "@") {
		return fmt.Errorf("must be @<file in the bundle>, not inline content")
	}
	_, err := BundleRel(strings.TrimPrefix(v, "@"))
	return err
}

// wantBlob: "name:@file", "name:+ofs@file" or "name:0xHEX". The name is a Lua
// variable; the payload is a bundle file or a hex literal, never an arbitrary
// path.
func wantBlob(v string) error {
	name, rest, ok := strings.Cut(v, ":")
	if !ok || name == "" {
		return fmt.Errorf("must be name:@file or name:0xHEX")
	}
	if !blobName.MatchString(name) {
		return fmt.Errorf("blob name %q is not acceptable", clip(name))
	}
	if strings.HasPrefix(rest, "0x") || strings.HasPrefix(rest, "0X") {
		if !hexLiteral.MatchString(rest) {
			return fmt.Errorf("hex blob is malformed")
		}
		return nil
	}
	// "@file" or "+ofs@file".
	if off, file, ok := strings.Cut(rest, "@"); ok {
		if off != "" && !blobOffset.MatchString(off) {
			return fmt.Errorf("blob offset %q is not a number", clip(off))
		}
		_, err := BundleRel(file)
		return err
	}
	return fmt.Errorf("blob payload must be @file or 0xHEX")
}

var (
	blobName   = reAll(`^[A-Za-z_][A-Za-z0-9_]{0,63}$`)
	blobOffset = reAll(`^\+[0-9]{1,9}$`)
	hexLiteral = reAll(`^0[xX][0-9A-Fa-f]{2,}$`)
)

// tokenizePreset splits a preset into argv the way winws2 reads a preset line:
// shell-style per line (single and double quotes honoured), with # starting a
// comment at a token boundary, blank lines ignored. winws2 falls back to a
// plain whitespace split when a line will not parse as shell; a signed preset
// is written to parse, so a quote that never closes is a malformed bundle and
// is refused rather than guessed at. Text with no options gives no tokens and
// no error; ParsePreset is the one to refuse an empty preset.
func tokenizePreset(s string) ([]string, error) {
	var out []string
	for ln, line := range strings.Split(s, "\n") {
		line = strings.TrimRight(line, "\r")
		toks, err := tokenizeLine(line)
		if err != nil {
			return nil, fmt.Errorf("preset line %d: %w", ln+1, err)
		}
		out = append(out, toks...)
	}
	return out, nil
}

func tokenizeLine(line string) ([]string, error) {
	var toks []string
	var cur strings.Builder
	inTok := false
	quote := byte(0) // 0, '\'' or '"'
	flush := func() {
		if inTok {
			toks = append(toks, cur.String())
			cur.Reset()
			inTok = false
		}
	}
	for i := 0; i < len(line); i++ {
		c := line[i]
		if quote != 0 {
			if c == quote {
				quote = 0
			} else {
				cur.WriteByte(c)
			}
			continue
		}
		switch {
		case c == '#' && !inTok:
			// A comment runs to end of line; but only when it starts a token, so
			// a '#' inside a value (rare, but legal in a raw filter) is kept.
			return toks, nil
		case c == ' ' || c == '\t':
			flush()
		case c == '\'' || c == '"':
			inTok = true
			quote = c
		default:
			inTok = true
			cur.WriteByte(c)
		}
	}
	if quote != 0 {
		return nil, fmt.Errorf("a quote is never closed")
	}
	flush()
	return toks, nil
}

func set(xs ...string) map[string]bool {
	m := make(map[string]bool, len(xs))
	for _, x := range xs {
		m[x] = true
	}
	return m
}

// clip shortens a value for an error message so a huge token cannot flood a log.
func clip(s string) string {
	if len(s) > 60 {
		return s[:60] + "…"
	}
	return s
}
