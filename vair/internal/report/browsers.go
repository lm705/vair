package report

import (
	"bufio"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"

	"vair/internal/osutil"
)

// The browsers' own DNS. A browser with "secure DNS" on asks its DNS-over-HTTPS
// server itself, over 443, and never the system's resolver: in a tunnel the
// lookup still goes through it, but past Vair's DNS and its rules — a site on
// a list then opens by the wrong path, and a DNS leak test shows the
// browser's server. Read are the browsers' settings files and policies, and
// of them only these settings: Chromium's "Local State" decoded into one
// field (the rest of the file, accounts and profiles, is never kept), and
// Firefox's network.trr lines.

type chromiumLocalState struct {
	DNSOverHTTPS *struct {
		Mode      string `json:"mode"`
		Templates string `json:"templates"`
	} `json:"dns_over_https"`
}

// reportBrowserDNS is the browsers' DNS section.
func reportBrowserDNS() string {
	var b strings.Builder
	b.WriteString("\n── Browsers' own DNS (DNS over HTTPS) ──\n")
	n := 0
	for _, br := range chromiumDirs() {
		if line, ok := chromiumDoH(br.name, br.dir); ok {
			b.WriteString(line)
			n++
		}
	}
	for i, prof := range firefoxProfiles() {
		mode, uri := firefoxTRR(filepath.Join(prof, "prefs.js"))
		n++
		// "TRR mode", not the setting's dotted name, which the masker would
		// take for a host.
		fmt.Fprintf(&b, "  Firefox, profile %d: TRR mode %s%s\n", i+1, firefoxModeText(mode), templateText(uri))
	}
	for _, p := range reportBrowserPolicies() {
		fmt.Fprintf(&b, "  %s\n", p)
		n++
	}
	if n == 0 {
		b.WriteString("  no Chromium browser or Firefox found\n")
	}
	return b.String()
}

// chromiumDoH is one Chromium browser's line; ok is false when it is not
// installed for this user.
func chromiumDoH(name, dir string) (string, bool) {
	f, err := os.Open(filepath.Join(dir, "Local State"))
	if err != nil {
		return "", false
	}
	defer f.Close()
	var ls chromiumLocalState
	err = json.NewDecoder(bufio.NewReader(f)).Decode(&ls)
	switch {
	case err != nil:
		return fmt.Sprintf("  %s: settings not readable\n", name), true
	case ls.DNSOverHTTPS == nil || ls.DNSOverHTTPS.Mode == "":
		return fmt.Sprintf("  %s: secure DNS not set (the browser's default: automatic, only with the system's own DNS provider)\n", name), true
	}
	return fmt.Sprintf("  %s: secure DNS %s%s\n", name, ls.DNSOverHTTPS.Mode, templateText(ls.DNSOverHTTPS.Templates)), true
}

type browserDir struct{ name, dir string }

func chromiumDirs() []browserDir {
	home, _ := os.UserHomeDir()
	if runtime.GOOS == "windows" {
		local, roaming := os.Getenv("LOCALAPPDATA"), os.Getenv("APPDATA")
		return []browserDir{
			{"Chrome", filepath.Join(local, `Google\Chrome\User Data`)},
			{"Edge", filepath.Join(local, `Microsoft\Edge\User Data`)},
			{"Yandex Browser", filepath.Join(local, `Yandex\YandexBrowser\User Data`)},
			{"Brave", filepath.Join(local, `BraveSoftware\Brave-Browser\User Data`)},
			{"Vivaldi", filepath.Join(local, `Vivaldi\User Data`)},
			{"Opera", filepath.Join(roaming, `Opera Software\Opera Stable`)},
			{"Opera GX", filepath.Join(roaming, `Opera Software\Opera GX Stable`)},
		}
	}
	cfg := filepath.Join(home, ".config")
	return []browserDir{
		{"Chrome", filepath.Join(cfg, "google-chrome")},
		{"Chromium", filepath.Join(cfg, "chromium")},
		{"Edge", filepath.Join(cfg, "microsoft-edge")},
		{"Yandex Browser", filepath.Join(cfg, "yandex-browser")},
		{"Brave", filepath.Join(cfg, "BraveSoftware", "Brave-Browser")},
		{"Vivaldi", filepath.Join(cfg, "vivaldi")},
		{"Opera", filepath.Join(cfg, "opera")},
	}
}

// firefoxProfiles are the profile folders; their names are not reported.
func firefoxProfiles() []string {
	home, _ := os.UserHomeDir()
	var roots []string
	if runtime.GOOS == "windows" {
		roots = []string{filepath.Join(os.Getenv("APPDATA"), `Mozilla\Firefox\Profiles`)}
	} else {
		roots = []string{filepath.Join(home, ".mozilla", "firefox"), filepath.Join(home, "snap", "firefox", "common", ".mozilla", "firefox")}
	}
	var out []string
	for _, r := range roots {
		ents, err := os.ReadDir(r)
		if err != nil {
			continue
		}
		for _, e := range ents {
			if e.IsDir() && osutil.FileExists(filepath.Join(r, e.Name(), "prefs.js")) {
				out = append(out, filepath.Join(r, e.Name()))
			}
		}
	}
	return out
}

var reTRR = regexp.MustCompile(`^user_pref\("network\.trr\.(mode|uri)",\s*"?([^")]*)"?\);`)

// firefoxTRR reads network.trr.mode and network.trr.uri, and nothing else.
func firefoxTRR(prefs string) (mode, uri string) {
	f, err := os.Open(prefs)
	if err != nil {
		return "", ""
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64<<10), 4<<20)
	for sc.Scan() {
		if m := reTRR.FindStringSubmatch(sc.Text()); m != nil {
			if m[1] == "mode" {
				mode = m[2]
			} else {
				uri = m[2]
			}
		}
	}
	return mode, uri
}

func firefoxModeText(m string) string {
	switch m {
	case "", "0":
		return "0 (default: off unless Firefox turns it on in the region)"
	case "2":
		return "2 (DNS over HTTPS first, the system's DNS when it fails)"
	case "3":
		return "3 (DNS over HTTPS only)"
	case "5":
		return "5 (off)"
	}
	return m
}

// templateText is a DoH server's address as the report shows it, without
// the template's variable part.
func templateText(t string) string {
	t = strings.TrimSpace(t)
	if t == "" {
		return ""
	}
	t = strings.ReplaceAll(t, "{?dns}", "")
	return ", server " + strings.Join(strings.Fields(t), " ")
}
