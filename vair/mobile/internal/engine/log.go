package engine

import (
	"regexp"
	"strings"

	"vair/mobile/internal/phone"

	"github.com/sagernet/sing-box/log"
	xlog "github.com/xtls/xray-core/common/log"
)

// boxLog passes sing-box's warnings and errors on to the app. sing-box hands a
// writer like this one every line, whatever level its configuration sets, and
// the lines below a warning name each site the phone connects to. The others may
// name one that failed (Nameless).
type boxLog struct{ phone *phone.Phone }

var colors = regexp.MustCompile(`\x1b\[[0-9;]*m`)

func (l boxLog) WriteMessage(level log.Level, message string) {
	if level > log.LevelWarn {
		return
	}
	name := "error"
	if level == log.LevelWarn {
		name = "warning"
	}
	l.phone.Log(name, "sing-box: %s", phone.Nameless(colors.ReplaceAllString(message, "")))
}

// xrayLog does the same with xray's. What is not a GeneralMessage is its list
// of the connections made.
type xrayLog struct{}

func (xrayLog) Handle(m xlog.Message) {
	p := current.Load()
	if p == nil || probes.Load() > 0 {
		return // one log for all the instances: a test's cannot be told from the connection's
	}
	g, ok := m.(*xlog.GeneralMessage)
	if !ok || strings.HasSuffix(g.String(), " started") { // which it says as a warning
		return
	}
	switch g.Severity {
	case xlog.Severity_Error:
		p.Log("error", "xray: %s", phone.Nameless(g.String()))
	case xlog.Severity_Warning:
		p.Log("warning", "xray: %s", phone.Nameless(g.String()))
	}
}
