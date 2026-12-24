// Package zapret is the trusted half of the DPI-bypass engine: the code that
// decides what the privileged helper will let winws2 (Windows) or nfqws2
// (Linux) run. It is imported by the helper, which runs as SYSTEM/root, so like
// package validate it treats everything the unprivileged app sends as hostile
// and admits only what it recognises.
//
// Two gates live here. The bundle gate (this file) proves the presets, Lua and
// lists came from the project and arrived intact — an Ed25519 signature over
// the manifest, then a SHA-256 over every file. The preset gate (preset.go)
// proves the command line winws2 is given cannot be turned into a lever on the
// SYSTEM process: a fixed set of options, and every file path kept inside the
// bundle directory the helper owns.
//
// It imports nothing of vair/core, for the same reason package api does not:
// none of the app's config store, SQLite or HTTP belongs in a process this
// privileged.
package zapret

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
)

// BundlePublicKey is the Ed25519 public key the DPI bundle is signed with,
// base64. It is a SEPARATE key from the release key in core: the bundle is
// re-signed often, as presets and lists keep up with the DPI, and a key used
// that often must not be the one that can replace the program itself. Public by
// nature — it verifies, it cannot sign.
//
// Empty in a build that has none, and an empty key verifies nothing, so the
// helper refuses every bundle rather than accepting any — the safe direction.
// Set it with the key printed by `go run ./scripts/sign-manifest -genkey`
// (a second key pair, kept apart from the release key).
//
// The bundle key (2026-11-14): its private half is ~/.vair/bundle.key on the
// maintainer's machine, kept apart from the release key that signs
// version.json. It replaced the development key the 3.0.0 work was signed with
// (~/.vair/bundle-dev.key), whose bundles this build no longer accepts. Seal it
// with a passphrase at rest: `go run ./scripts/sign-manifest -encrypt -key
// ~/.vair/bundle.key`, then sign with -key ~/.vair/bundle.key.enc.
const BundlePublicKey = "abP9soAuChNJ1kvDgBdj2n+uXnADoDPBD60tHKi/cBM="

// ErrUnverified is returned for anything that leaves the bundle unproven: a
// malformed or missing signature, a key the build does not have, or bytes that
// do not match what was signed.
var ErrUnverified = errors.New("the DPI bundle could not be verified")

// Manifest describes one signed bundle. The helper reads it only after the
// signature over its exact bytes has checked out, so every field here is
// trusted once Verify has passed — but the files it names are checked against
// their SHA-256s before use, and the presets through the preset gate.
type Manifest struct {
	// Version is the bundle's version, a date like "2026.10.24". Compared as a
	// plain string; the channel only ever moves forward.
	Version string `json:"version"`
	// MinVair is the lowest Vair version this bundle is meant for, so an old
	// app does not load presets written for engine features it lacks. Empty
	// means any.
	MinVair string `json:"min_vair,omitempty"`
	// LuaCompat is winws2's Lua compatibility number (the manual's
	// LUA_COMPAT_VER). The helper refuses a bundle whose number is not the one
	// the shipped winws2 understands, rather than letting the engine fail
	// obscurely at launch.
	LuaCompat int `json:"lua_compat"`
	// Archive is the SHA-256 of the gzip+tar archive, hex. It covers the whole
	// delivery; the per-file sums below are checked after unpacking as a second
	// line against a tampered-with archive that still hashes right (it cannot,
	// but the belt-and-braces check is cheap).
	Archive string `json:"archive_sha256"`
	// ArchiveURL is where the app fetches the archive when it does not have this
	// version yet (the signed update channel). https only; it decides only what
	// is downloaded, never what is trusted — the bytes are checked against
	// Archive and the signature regardless. Empty for a bundle that ships
	// embedded and is never fetched.
	ArchiveURL string `json:"archive_url,omitempty"`

	Presets  []Preset `json:"presets"`
	Services []DomSet `json:"services"`
	Subnets  []DomSet `json:"subnets,omitempty"`
	// VPN are the strategies for the VPN servers' own handshake (vpn.go): one
	// profile each, in files of their own. Optional; older bundles have none.
	VPN []Preset `json:"vpn,omitempty"`
	// Files maps every path the archive unpacks to (bundle-relative, forward
	// slashes) to its SHA-256, hex. The helper checks each file it is about to
	// use against this, so a file not listed here is a file the preset gate
	// will not open.
	Files map[string]string `json:"files"`
}

// Preset is one named strategy the user can pick. File is the preset file,
// bundle-relative; Game says it has a UDP game section GameFilter turns on.
type Preset struct {
	ID   string            `json:"id"`
	Name map[string]string `json:"name"` // lang -> display name
	File string            `json:"file"`
	Game bool              `json:"game,omitempty"`
	// Group names where a preset comes from when it is not one of Vair's own
	// ("flowseal"), for the window to list such presets together. Empty for
	// Vair's own presets.
	Group string `json:"group,omitempty"`
	// IPSet says the preset has profiles for the IP sets (an "#@ipset"
	// section); the builder takes it from the file.
	IPSet bool `json:"ipset,omitempty"`
	// Kind is the kind of VPN server a VPN strategy is for (api.VPNProto*):
	// empty for TLS, the only kind before 3.1.0, "quic" or "wireguard". Only
	// the VPN strategies have one.
	Kind string `json:"kind,omitempty"`
}

// DomSet is a named set of domains (a service like "youtube") or subnets (a
// set like "telegram"), backed by a list file in the bundle.
type DomSet struct {
	ID   string            `json:"id"`
	Name map[string]string `json:"name"`
	File string            `json:"file"`
	// Default marks a set the app turns on out of the box, before the user has
	// chosen anything — so the bundle decides the sensible default, not the app.
	Default bool `json:"default,omitempty"`
	// Check are a few https addresses of the set's sites the app opens to see
	// whether a preset gets through (the preset picker). The helper never opens
	// them; they are here so the bundle, which knows the sites, picks addresses
	// that answer, rather than the app guessing from a list of domains.
	Check []string `json:"check,omitempty"`
}

// MaxCheckURLs bounds the check addresses one set may carry.
const MaxCheckURLs = 4

// idRE is the shape of every id in the manifest — a preset's, a service's, a
// subnet set's. Narrow on purpose: an id becomes part of a lookup and is shown
// to the user, never a path, and this keeps it that way.
var idRE = reAll(`^[a-z0-9][a-z0-9_-]{0,39}$`)

// Verify checks sig (base64 Ed25519) over manifest with the built-in key and
// returns the parsed manifest. Everything downstream trusts the result, so this
// is the one place the bytes and the signature meet.
func Verify(manifest []byte, sig string) (*Manifest, error) {
	return VerifyWith(BundlePublicKey, manifest, sig)
}

// VerifyWith is the testable half: the key is a parameter so a test signs with
// its own throwaway pair.
func VerifyWith(pubB64 string, manifest []byte, sig string) (*Manifest, error) {
	pub, err := base64.StdEncoding.DecodeString(strings.TrimSpace(pubB64))
	if err != nil || len(pub) != ed25519.PublicKeySize {
		return nil, ErrUnverified
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(sig))
	if err != nil || len(raw) != ed25519.SignatureSize {
		return nil, ErrUnverified
	}
	if !ed25519.Verify(ed25519.PublicKey(pub), manifest, raw) {
		return nil, ErrUnverified
	}
	var m Manifest
	if err := json.Unmarshal(manifest, &m); err != nil {
		// A signature that checks out over JSON that does not parse is a signing
		// mistake, not an attack, but it still cannot be used.
		return nil, fmt.Errorf("%w: manifest is not valid JSON: %v", ErrUnverified, err)
	}
	if err := m.Check(); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrUnverified, err)
	}
	return &m, nil
}

// Check rejects a manifest whose own fields are malformed — a bad id, a file
// path that escapes the bundle, a preset with no file. Checked here so the rest
// of the package can take the manifest at its word; the bundle builder runs the
// same check before there is anything to sign.
func (m *Manifest) Check() error {
	if m.Version == "" {
		return errors.New("manifest has no version")
	}
	if m.MinVair != "" {
		if _, ok := dottedParts(m.MinVair); !ok {
			return fmt.Errorf("min_vair %q is not a version", m.MinVair)
		}
	}
	if m.Files == nil {
		return errors.New("manifest lists no files")
	}
	if m.ArchiveURL != "" && !strings.HasPrefix(m.ArchiveURL, "https://") {
		return fmt.Errorf("archive_url must be https")
	}
	for p := range m.Files {
		if _, err := BundleRel(p); err != nil {
			return fmt.Errorf("file %q: %w", p, err)
		}
	}
	seen := map[string]bool{}
	check := func(kind, id, file string) error {
		if !idRE.MatchString(id) {
			return fmt.Errorf("%s id %q is not acceptable", kind, id)
		}
		if seen[kind+"/"+id] {
			return fmt.Errorf("duplicate %s id %q", kind, id)
		}
		seen[kind+"/"+id] = true
		if _, err := BundleRel(file); err != nil {
			return fmt.Errorf("%s %q: %w", kind, id, err)
		}
		if _, ok := m.Files[cleanSlash(file)]; !ok {
			return fmt.Errorf("%s %q names %q, which the manifest does not list", kind, id, file)
		}
		return nil
	}
	if len(m.Presets) == 0 {
		return errors.New("manifest defines no presets")
	}
	for _, p := range m.Presets {
		if err := check("preset", p.ID, p.File); err != nil {
			return err
		}
	}
	for _, s := range m.Services {
		if err := check("service", s.ID, s.File); err != nil {
			return err
		}
		if len(s.Check) > MaxCheckURLs {
			return fmt.Errorf("service %q has %d check addresses, over the %d limit", s.ID, len(s.Check), MaxCheckURLs)
		}
		for _, u := range s.Check {
			if err := checkURLShape(u); err != nil {
				return fmt.Errorf("service %q: %w", s.ID, err)
			}
		}
	}
	for _, s := range m.Subnets {
		if err := check("subnet", s.ID, s.File); err != nil {
			return err
		}
	}
	for _, v := range m.VPN {
		if err := check("vpn", v.ID, v.File); err != nil {
			return err
		}
		if _, err := VPNKind(v.Kind); err != nil {
			return fmt.Errorf("vpn %q: %w", v.ID, err)
		}
	}
	for _, p := range m.Presets {
		if p.Kind != "" {
			return fmt.Errorf("preset %q has a kind, which only a VPN strategy has", p.ID)
		}
	}
	return nil
}

// EngineLuaCompat is the Lua compatibility number of the winws2/nfqws2 this
// build ships (the engine's NFQWS2_COMPAT_VER; zapret-lib.lua refuses to load
// under any other). It moves only when the pinned engine does.
const EngineLuaCompat = 6

// CheckCompat refuses a bundle this build cannot run, before it replaces the
// one in use: Lua written for another engine generation, or presets meant for a
// newer Vair. Both are honest mistakes of a signed bundle rather than attacks,
// and both would otherwise surface as an engine that dies at launch with a
// message about Lua. vair is this build's version; when it is not a release
// number (a development build) the min_vair half is skipped.
func (m *Manifest) CheckCompat(vair string) error {
	if m.LuaCompat != EngineLuaCompat {
		return fmt.Errorf("the DPI sets are written for engine generation %d and this Vair runs generation %d — update Vair", m.LuaCompat, EngineLuaCompat)
	}
	if m.MinVair != "" {
		if c, ok := compareDotted(vair, m.MinVair); ok && c < 0 {
			return fmt.Errorf("the DPI sets need Vair %s or newer, and this is %s", m.MinVair, vair)
		}
	}
	return nil
}

// compareDotted compares two dotted version numbers ("3.0.0") numerically. ok is
// false when either is not one.
func compareDotted(a, b string) (c int, ok bool) {
	pa, oka := dottedParts(a)
	pb, okb := dottedParts(b)
	if !oka || !okb {
		return 0, false
	}
	for i := 0; i < len(pa) || i < len(pb); i++ {
		var x, y int
		if i < len(pa) {
			x = pa[i]
		}
		if i < len(pb) {
			y = pb[i]
		}
		if x != y {
			if x < y {
				return -1, true
			}
			return 1, true
		}
	}
	return 0, true
}

func dottedParts(v string) ([]int, bool) {
	v = strings.TrimSpace(v)
	if v == "" {
		return nil, false
	}
	var out []int
	for _, p := range strings.Split(v, ".") {
		if p == "" || len(p) > 9 {
			return nil, false
		}
		n := 0
		for i := 0; i < len(p); i++ {
			if p[i] < '0' || p[i] > '9' {
				return nil, false
			}
			n = n*10 + int(p[i]-'0')
		}
		out = append(out, n)
	}
	return out, true
}

// checkURLShape admits a check address: https, short, a host name and nothing
// that is not printable. The app opens these; the helper only passes them on.
func checkURLShape(u string) error {
	if len(u) > 200 || !strings.HasPrefix(u, "https://") {
		return fmt.Errorf("check address %q must be https and short", clip(u))
	}
	if strings.ContainsFunc(u, func(r rune) bool { return r <= 0x20 || r == 0x7f || r > 0x7e }) {
		return fmt.Errorf("check address %q has a character not allowed in it", clip(u))
	}
	host := strings.TrimPrefix(u, "https://")
	if i := strings.IndexAny(host, "/?#"); i >= 0 {
		host = host[:i]
	}
	if _, err := CleanDomain(host); err != nil {
		return fmt.Errorf("check address %q: %w", clip(u), err)
	}
	return nil
}

// VerifyArchive checks the archive bytes against the manifest's SHA-256.
func (m *Manifest) VerifyArchive(archive []byte) error {
	if !sha256Is(archive, m.Archive) {
		return fmt.Errorf("%w: archive does not match the manifest's checksum", ErrUnverified)
	}
	return nil
}

// VerifyFile checks one unpacked file's bytes against the manifest. A path the
// manifest does not list, or bytes that do not match, is refused — so the
// preset gate opens only files the signature covers.
func (m *Manifest) VerifyFile(bundleRel string, data []byte) error {
	want, ok := m.Files[cleanSlash(bundleRel)]
	if !ok {
		return fmt.Errorf("%w: %q is not in the manifest", ErrUnverified, bundleRel)
	}
	if !sha256Is(data, want) {
		return fmt.Errorf("%w: %q does not match its checksum", ErrUnverified, bundleRel)
	}
	return nil
}

// Preset returns the preset with id, or false.
func (m *Manifest) Preset(id string) (Preset, bool) {
	for _, p := range m.Presets {
		if p.ID == id {
			return p, true
		}
	}
	return Preset{}, false
}

// VPNStrategy returns the VPN strategy with id, or false.
func (m *Manifest) VPNStrategy(id string) (Preset, bool) {
	for _, p := range m.VPN {
		if p.ID == id {
			return p, true
		}
	}
	return Preset{}, false
}

// Service returns the domain set with id, or false.
func (m *Manifest) Service(id string) (DomSet, bool) { return findSet(m.Services, id) }

// Subnet returns the subnet set with id, or false.
func (m *Manifest) Subnet(id string) (DomSet, bool) { return findSet(m.Subnets, id) }

func findSet(sets []DomSet, id string) (DomSet, bool) {
	for _, s := range sets {
		if s.ID == id {
			return s, true
		}
	}
	return DomSet{}, false
}

func sha256Is(data []byte, hexWant string) bool {
	sum := sha256.Sum256(data)
	want, err := hex.DecodeString(strings.TrimSpace(hexWant))
	if err != nil || len(want) != len(sum) {
		return false
	}
	// Length-checked above; a byte compare is fine — these are digests of
	// trusted-once data, not secrets a timing side-channel threatens.
	return hex.EncodeToString(sum[:]) == strings.ToLower(strings.TrimSpace(hexWant))
}
