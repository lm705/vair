package enginecfg

import (
	"cmp"
	"encoding/json"
	"net/netip"
	"regexp"
	"slices"
	"strings"

	"vair/internal/link"
)

// Some configurations xray starts with, and then stops altogether at the first
// connection: it panics where nothing catches it, or goes round in a circle until it
// has all the memory. One such server in a list ends the tests of the others and, on
// a phone, the app.

const (
	disguiseTooLong = "the HTTP disguise is too long for xray"
	sendThroughName = "sendThrough is not an IP address"
	downloadNowhere = "downloadSettings has no server address"
	downloadOther   = "downloadSettings has another network than xhttp"
	maskNegative    = "finalmask has a negative number"
	throughAnother  = "the configuration connects through another outbound"
)

// xrayBuffer is the piece of memory xray writes the disguise into, whole or not
// at all. What it adds of its own fits in the rest.
const xrayBuffer = 8192 - 1024

// xrayStops is why xray would stop over a node, "" when it does not.
func xrayStops(n *link.Node) string {
	return stopsOver(new(Options).xrayOutbound(n), true)
}

func stopsOver(v interface{}, outbound bool) string {
	switch x := v.(type) {
	case map[string]interface{}:
		for key, value := range x {
			why := ""
			switch strings.ToLower(key) {
			case "sendthrough":
				if outbound {
					why = sendsThrough(value)
				}
			case "request":
				// As JSON it is no shorter than as a request.
				if text, _ := json.Marshal(value); len(text) > xrayBuffer {
					why = disguiseTooLong
				}
			case "downloadsettings":
				if m, ok := value.(map[string]interface{}); ok {
					why = downloads(m)
				}
			case "finalmask":
				if negative(value) {
					why = maskNegative
				}
			case "dialerproxy":
				// There is no outbound here for it but the server itself. The hops
				// of a chain get theirs later, from Vair.
				if link.JSONStr(value) != "" {
					why = throughAnother
				}
			case "proxysettings":
				if m, ok := value.(map[string]interface{}); ok && folded(m)["tag"] != "" {
					why = throughAnother
				}
			}
			if why == "" {
				why = stopsOver(value, false)
			}
			if why != "" {
				return why
			}
		}
	case []interface{}:
		for _, value := range x {
			if why := stopsOver(value, false); why != "" {
				return why
			}
		}
	}
	return ""
}

// downloads looks where xhttp is to download from: a server, over xhttp too.
func downloads(m map[string]interface{}) string {
	has := folded(m)
	if has["address"] == "" {
		return downloadNowhere
	}
	if by := cmp.Or(has["method"], has["network"]); by != "xhttp" && by != "splithttp" {
		return downloadOther
	}
	return ""
}

// folded are the texts of m, whatever the case of their names: so xray reads them.
func folded(m map[string]interface{}) map[string]string {
	out := map[string]string{}
	for key, value := range m {
		out[strings.ToLower(key)] = strings.ToLower(link.JSONStr(value))
	}
	return out
}

// below is a number less than zero as xray reads one, alone or in a range.
var below = regexp.MustCompile(`^-\d|^\d+--\d`)

// maskTexts are the fields of a finalmask that are anybody's text.
var maskTexts = map[string]bool{"password": true, "username": true, "value": true, "packet": true, "hostname": true, "alphabet": true}

// negative says whether a finalmask has a number below zero in it. xray takes the
// lengths, the delays and the ranges of its masks as they are and cuts a packet by
// them.
func negative(v interface{}) bool {
	switch x := v.(type) {
	case map[string]interface{}:
		for key, value := range x {
			if !maskTexts[strings.ToLower(key)] && negative(value) {
				return true
			}
		}
	case []interface{}:
		return slices.ContainsFunc(x, negative)
	case string:
		return below.MatchString(x)
	case json.Number:
		return strings.HasPrefix(x.String(), "-")
	case float64:
		return x < 0
	}
	return false
}

// sendsThrough looks at the address of this device a connection is to leave from.
// xray takes a name for one, and stops when it gets to use it.
func sendsThrough(v interface{}) string {
	s, ok := v.(string)
	if !ok {
		return ""
	}
	if _, err := netip.ParseAddr(s); err == nil {
		return ""
	}
	if _, err := netip.ParsePrefix(s); err == nil {
		return ""
	}
	return sendThroughName
}
