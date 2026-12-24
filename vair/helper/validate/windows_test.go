package validate

import (
	"strings"
	"testing"
)

// The directory the Windows service stages rule-sets in, as it will pass it.
var winOpt = Options{Windows: true, AllowedPathPrefixes: []string{`C:\ProgramData\Vair\rulesets`}}

// winGood is the Windows shape of the fixture: the adapter name the Windows app
// generates and a rule-set staged by the service.
var winGood = strings.NewReplacer(
	`"interface_name": "vair0"`, `"interface_name": "vair-4053"`,
	`"/usr/lib/vair/rulesets/geosite-ru.srs"`, `"C:\\ProgramData\\Vair\\rulesets\\geosite-ru.srs"`,
).Replace(good)

func TestWindowsAcceptsWhatTheAppGenerates(t *testing.T) {
	if winGood == good {
		t.Fatal("the fixture changed shape; this test edits it by hand")
	}
	if _, err := Config([]byte(winGood), winOpt); err != nil {
		t.Fatalf("a Windows config of the shape we generate must pass: %v", err)
	}
	// And the Linux judgement of the same document refuses it: the two modes
	// are not interchangeable, so a caller that forgot to say which one it
	// wants fails closed.
	if _, err := Config([]byte(winGood), opt); err == nil {
		t.Fatal("a Windows config passed the Linux check")
	}
}

// Every way Windows has of spelling a path that is not the plain one, and the
// plain ones that must still pass.
func TestWindowsPaths(t *testing.T) {
	accept := []string{
		`C:\ProgramData\Vair\rulesets\geosite-ru.srs`,
		`c:\programdata\vair\RULESETS\geoip-ru.srs`, // Windows compares names without case
		`C:/ProgramData/Vair/rulesets/x.srs`,        // forward slashes mean the same
		`C:\ProgramData\Vair\rulesets`,
	}
	for _, p := range accept {
		if err := checkPath("path", p, winOpt); err != nil {
			t.Errorf("%s: refused: %v", p, err)
		}
	}
	refuse := map[string]string{
		`C:\ProgramData\Vair-evil\x.srs`:                       "a sibling with the prefix as its start",
		`C:\ProgramData\Vair\rulesets\..\..\..\Windows\x.srs`:  "climbing out",
		`C:\ProgramData\Vair\rulesets\.\x.srs`:                 "a dot segment",
		`\\?\C:\ProgramData\Vair\rulesets\x.srs`:               "a verbatim path",
		`\\.\C:\ProgramData\Vair\rulesets\x.srs`:               "a device path",
		`\\server\share\x.srs`:                                 "a network share",
		`//server/share/x.srs`:                                 "a network share with slashes",
		`C:ProgramData\Vair\rulesets\x.srs`:                    "relative to the drive's current directory",
		`ProgramData\Vair\rulesets\x.srs`:                      "relative",
		`\ProgramData\Vair\rulesets\x.srs`:                     "rooted without a drive",
		`C:\ProgramData\Vair\rulesets\x.srs:hidden`:            "an alternate data stream",
		`C:\PROGRA~3\Vair\rulesets\x.srs`:                      "a short name",
		`C:\ProgramData\Vair\rulesets\x.srs.`:                  "a trailing dot",
		`C:\ProgramData\Vair\rulesets\x.srs `:                  "a trailing space",
		`C:\ProgramData\Vair\rulesets\nul`:                     "a device",
		`C:\ProgramData\Vair\rulesets\NUL.srs`:                 "a device with an extension",
		`C:\ProgramData\Vair\rulesets\com1.srs`:                "a serial port",
		`C:\ProgramData\Vair\rulesets\\x.srs`:                  "an empty segment",
		`D:\ProgramData\Vair\rulesets\x.srs`:                   "another drive",
		`C:\Users\Public\x.srs`:                                "a directory every user can write",
		`C:\ProgramData\Vair\rulesets\..`:                      "the parent",
		`1:\ProgramData\Vair\rulesets\x.srs`:                   "not a drive letter",
		`C:\ProgramData\Vair\rulesets\x.srs` + "\x00" + `.txt`: "a NUL inside",
	}
	for p, why := range refuse {
		if err := checkPath("path", p, winOpt); err == nil {
			t.Errorf("%s (%s): accepted", p, why)
		}
	}
}

func TestWindowsInterfaceNames(t *testing.T) {
	for _, name := range []string{"vair-0", "vair-4053", "vair-99999"} {
		cfg := `{"inbounds":[{"type":"tun","interface_name":"` + name + `"}]}`
		if _, err := Config([]byte(cfg), winOpt); err != nil {
			t.Errorf("%q should be accepted: %v", name, err)
		}
	}
	for _, name := range []string{"", "vair0", "vair-", "vair-123456", "Ethernet", "vair-1 ", "vair-1;x", "VAIR-1"} {
		cfg := `{"inbounds":[{"type":"tun","interface_name":"` + name + `"}]}`
		if _, err := Config([]byte(cfg), winOpt); err == nil {
			t.Errorf("%q should be refused", name)
		}
	}
}

// The escalations the Linux mode refuses are refused in the Windows one too:
// the mode changes how paths and names are spelled, not what is allowed.
func TestWindowsRefusesTheSameEscalations(t *testing.T) {
	for name, cfg := range map[string]string{
		"log to a file":        `{"log":{"output":"C:\\Windows\\System32\\x.dll"},"inbounds":[{"type":"tun","interface_name":"vair-1"}]}`,
		"the control API":      `{"experimental":{"clash_api":{"external_controller":"127.0.0.1:9090"}},"inbounds":[{"type":"tun","interface_name":"vair-1"}]}`,
		"a privileged port":    `{"inbounds":[{"type":"tun","interface_name":"vair-1"},{"type":"mixed","listen_port":445}]}`,
		"a certificate file":   `{"inbounds":[{"type":"tun","interface_name":"vair-1"}],"outbounds":[{"type":"trojan","tls":{"certificate_path":"C:\\Users\\win\\x.pem"}}]}`,
		"a Tailscale endpoint": `{"inbounds":[{"type":"tun","interface_name":"vair-1"}],"endpoints":[{"type":"tailscale"}]}`,
		"two tunnels":          `{"inbounds":[{"type":"tun","interface_name":"vair-1"},{"type":"tun","interface_name":"vair-2"}]}`,
	} {
		if _, err := Config([]byte(cfg), winOpt); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}
