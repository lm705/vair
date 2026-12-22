package core

import "vair/internal/logbuf"

// LogLine is one line of the log, as the interface gets it.
type LogLine = logbuf.Line

// GetLogs returns the log held in memory (newest last).
func GetLogs() []LogLine { return logs.Snapshot() }

// ImportantLogs returns the errors, warnings and Vair's own messages, which a
// verbose flood does not push out.
func ImportantLogs() []LogLine { return logs.Important() }

// ClearLogs empties the log buffer.
func ClearLogs() { logs.Clear() }

// LogEvent writes a line to the program's log from outside core — the place
// the user reads, which stderr is not.
func LogEvent(level, format string, args ...interface{}) { vlog(level, format, args...) }
