package logbuf

import (
	"bytes"
	"regexp"
	"strings"
)

// ansiRe matches ANSI SGR colour escapes (e.g. sing-box on Windows still
// emits them even when stderr is piped). We strip them before storing so the
// Logs panel shows clean text instead of "[31mERROR[0m".
var ansiRe = regexp.MustCompile("\x1b\\[[0-9;]*[a-zA-Z]")

// StripANSI returns s without its colour escapes.
func StripANSI(s string) string {
	// Fast path: most lines (all of xray's) carry no escapes, so skip the
	// regexp entirely unless an ESC byte is actually present. Matters under a
	// verbose flood where this runs tens of thousands of times per second.
	if strings.IndexByte(s, 0x1b) < 0 {
		return s
	}
	return ansiRe.ReplaceAllString(s, "")
}

// hasLevelWord reports whether a level word (ERROR, WARN, …) appears in the
// line as a word rather than as a fragment of something else. The infamous
// something else: sing-box's DNS answers — "dns: exchanged example.org NOERROR
// 171" — which the old substring test classified as errors, letting ordinary
// debug narration bypass the rate gate and evict real errors from the
// important-lines ring.
//
// A word starts at the start of the line, after a non-letter, or — the one
// lettered exception — after the 'm' that closes an ANSI SGR colour sequence:
// sing-box on Windows colours its level words even into a pipe (see ansiRe),
// so "\x1b[31mERROR" is an error and must not be filed under its colour code.
//
// Deliberately no right-boundary test: the formats this reads are known
// ("ERROR [id]", "FATAL[0000]", " WARN "), and WARN inside WARNING should
// match anyway. Allocation-free — it runs on every line of a verbose flood,
// on raw scanner bytes as well as strings, hence the generic.
func hasLevelWord[T ~string | ~[]byte](s T, word string) bool {
	n, w := len(s), len(word)
scan:
	for i := 0; i+w <= n; i++ {
		for k := 0; k < w; k++ {
			if s[i+k] != word[k] {
				continue scan
			}
		}
		if levelWordBoundary(s, i) {
			return true
		}
	}
	return false
}

func levelWordBoundary[T ~string | ~[]byte](s T, i int) bool {
	if i == 0 {
		return true
	}
	c := s[i-1]
	if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z') {
		return true
	}
	if c != 'm' {
		return false
	}
	// Walk back over the SGR parameters ("31", "0;91", …) to the "\x1b[" that
	// opened them; only then is the 'm' a colour code and not a word.
	k := i - 2
	for k >= 0 && (s[k] == ';' || s[k] >= '0' && s[k] <= '9') {
		k--
	}
	return k >= 1 && s[k] == '[' && s[k-1] == 0x1b
}

// ParseLevel classifies a raw stderr line by source so the UI can colour it.
// xray uses bracketed tags ([Warning]/[Info]/[Error]); sing-box prints the
// level word (WARN/INFO/ERROR/FATAL/DEBUG). Unrecognised lines are "raw".
//
// DEBUG files under "info" on purpose: isImportant keeps everything that is
// not "info", so a debug line left as "raw" would sit in the important ring —
// the ring that exists to survive exactly this kind of flood.
func ParseLevel(src, line string) string {
	switch {
	case strings.Contains(line, "[Error]") || strings.Contains(line, "[Fatal]") ||
		hasLevelWord(line, "ERROR") || hasLevelWord(line, "FATAL") ||
		hasLevelWord(line, "PANIC") || hasLevelWord(line, "panic:"):
		return "error"
	case strings.Contains(line, "[Warning]") || hasLevelWord(line, "WARN"):
		return "warn"
	case strings.Contains(line, "[Info]") || hasLevelWord(line, "INFO") || hasLevelWord(line, "DEBUG"):
		return "info"
	}
	return "raw"
}

// xray's bracketed tags, as bytes for the gate. sing-box's words go through
// hasLevelWord, which needs no byte copies of its own.
var xrayErrWarnTags = [][]byte{[]byte("[Error]"), []byte("[Fatal]"), []byte("[Warning]")}

// IsErrWarn mirrors ParseLevel's error/warn cases on raw scanner bytes,
// so the rate gate can classify a line WITHOUT allocating a string. Only the
// lines we actually keep get a string (scanner.Text()) allocated.
func IsErrWarn(b []byte) bool {
	for _, t := range xrayErrWarnTags {
		if bytes.Contains(b, t) {
			return true
		}
	}
	return hasLevelWord(b, "ERROR") || hasLevelWord(b, "FATAL") ||
		hasLevelWord(b, "PANIC") || hasLevelWord(b, "panic:") || hasLevelWord(b, "WARN")
}

// IsDebug reports a debug line of sing-box. xray has no such level, so its
// output is never one.
func IsDebug(src string, raw []byte) bool {
	return src == "singbox" && stamped(raw, "DEBUG")
}

// stamped reports whether a line of sing-box's has the level: it is the first word
// after the time, in a colour or without.
func stamped(raw []byte, level string) bool { return hasLevelWord(raw[:min(len(raw), 40)], level) }

// IsInfo reports a line of sing-box's at the level "info".
func IsInfo(src string, raw []byte) bool {
	return src == "singbox" && stamped(raw, "INFO")
}

// EmptyHTTPConnection reports a line sing-box's HTTP inbound prints, at ERROR,
// when a program opens a connection to the local HTTP proxy and closes it
// without sending a request:
//
//	… ERROR [3579582791 26ms] inbound/http[http-in]: process connection from 127.0.0.1:54529: read http request: EOF
//
// Vair does that itself on every start (waitForPort checks that the port is
// up), and browsers do it when they close a connection they opened ahead of
// time and never used. Nothing failed: the SOCKS and mixed inbounds and xray
// say nothing in the same case. Kept, the line only sent people looking for a
// fault in a connection that works. A request that does fail is printed
// differently and stays.
func EmptyHTTPConnection(src string, raw []byte) bool {
	return src == "singbox" &&
		bytes.HasSuffix(bytes.TrimRight(raw, "\r"), emptyHTTPConnTail) &&
		bytes.Contains(raw, emptyHTTPConnInbound)
}

var (
	emptyHTTPConnTail    = []byte(": read http request: EOF")
	emptyHTTPConnInbound = []byte(" inbound/http[")
)
