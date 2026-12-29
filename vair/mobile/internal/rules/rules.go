// Package rules is the lists the routing modes go by: which sites and addresses
// belong to a country, and which are blocked there. The app comes with them, and
// newer ones are loaded through the VPN alone (client/rules.go).
package rules

import (
	"bytes"
	"embed"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"vair/internal/osutil"
	"vair/mobile/internal/settings"

	"github.com/sagernet/sing-box/common/srs"
)

// The lists are the desktop program's, put here by build.sh, with the time of the
// oldest one in the file "date".
//
//go:embed all:files
var files embed.FS

// List is a list: what its file is called, and where a newer one is.
type List struct{ File, URL string }

const (
	sites     = "https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/"
	addresses = "https://raw.githubusercontent.com/SagerNet/sing-geoip/rule-set/geoip-"
	blocked   = "https://raw.githubusercontent.com/runetfreedom/russia-v2ray-rules-dat/release/sing-box/"
	gfw       = "https://raw.githubusercontent.com/Loyalsoldier/v2ray-rules-dat/release/gfw.txt"
)

// For Kazakhstan there are only the addresses.
var sitesOf = map[string]string{"ru": "geosite-category-ru.srs", "cn": "geosite-cn.srs", "ir": "geosite-category-ir.srs"}

// Of are the lists the settings need.
func Of(s settings.Settings) (out []List) {
	switch s.Mode {
	case settings.Countries:
		for _, c := range s.Countries {
			if name, ok := sitesOf[c]; ok {
				out = append(out, List{"geosite-" + c + ".srs", sites + name})
			}
			out = append(out, List{"geoip-" + c + ".srs", addresses + c + ".srs"})
		}
	case settings.BlockedInRU:
		out = []List{
			{"geosite-ru-blocked.srs", blocked + "rule-set-geosite/geosite-ru-blocked.srs"},
			{"geoip-ru-blocked.srs", blocked + "rule-set-geoip/geoip-ru-blocked.srs"},
		}
	case settings.BlockedInCN:
		out = []List{{"gfw.txt", gfw}}
	}
	return out
}

// Prepare puts the lists the settings need into a folder, unless newer ones are
// there.
func Prepare(dir string, s settings.Settings) error {
	lists := Of(s)
	if len(lists) == 0 {
		return nil
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	var made time.Time
	if text, err := files.ReadFile("files/date"); err == nil {
		if at, err := strconv.ParseInt(strings.TrimSpace(string(text)), 10, 64); err == nil {
			made = time.Unix(at, 0)
		}
	}
	var problems error
	for _, l := range lists {
		path := filepath.Join(dir, l.File)
		if info, err := os.Stat(path); err == nil && !info.ModTime().Before(made) {
			continue
		}
		data, err := files.ReadFile("files/" + l.File)
		if err == nil {
			err = osutil.WriteFileDurable(path, data, 0o600)
		}
		if err == nil {
			// So that a list the app came with is as old as it is.
			err = os.Chtimes(path, made, made)
		}
		problems = errors.Join(problems, err)
	}
	return problems
}

// Age is how old the list in a folder is.
func (l List) Age(dir string, now time.Time) time.Duration {
	info, err := os.Stat(filepath.Join(dir, l.File))
	if err != nil {
		return 1<<63 - 1
	}
	return max(now.Sub(info.ModTime()), 0)
}

var errNotAList = errors.New("the answer is not a list")

// Replace puts a list just loaded in place of the one in the folder, if it is
// one: a page of a hotel's Wi-Fi is not. A running engine takes it by itself.
func (l List) Replace(dir string, data []byte) error {
	if strings.HasSuffix(l.File, ".srs") {
		if _, err := srs.Read(bytes.NewReader(data), false); err != nil {
			return errNotAList
		}
	} else if start := bytes.TrimSpace(data[:min(len(data), 512)]); len(start) == 0 || start[0] == '<' {
		return errNotAList
	}
	return osutil.WriteFileDurable(filepath.Join(dir, l.File), data, 0o600)
}
