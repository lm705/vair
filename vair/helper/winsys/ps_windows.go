package winsys

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"time"
)

// createNoWindow keeps a console program from flashing a window.
const createNoWindow = 0x08000000

// Hide prepares a child process to run without a window — every program this
// package starts is a console one.
func Hide(cmd *exec.Cmd) {
	if cmd.SysProcAttr == nil {
		cmd.SysProcAttr = &syscall.SysProcAttr{}
	}
	cmd.SysProcAttr.HideWindow = true
	cmd.SysProcAttr.CreationFlags |= createNoWindow
}

// NL is the newline used when joining a script — PowerShell reads carriage
// returns fine, but a bare \n keeps the command line shorter.
const NL = "\n"

// PSArgs is how every PowerShell launch of ours passes its script: as the plain
// text of -Command, without a profile and without waiting on a person.
//
// The script used to go as -EncodedCommand, with -ExecutionPolicy Bypass beside
// it, and that pair is the first thing behaviour monitors and sandbox rules look
// for: base64 handed to PowerShell, from a service running as SYSTEM, is how
// malware starts its payload. Neither did anything here that plain text does
// not. -EncodedCommand is decoded into the very string -Command takes, and the
// command line reaches PowerShell as UTF-16 either way, so Cyrillic paths and
// quotes arrive intact (TestPSArgsCarryTheScriptIntact). The execution policy
// governs script files and module scripts, not a command given on the command
// line, and the modules we call are Windows' own and load under the strictest
// local policy (TestPSRunsOurCmdletsUnderTheDefaultPolicy); a policy set by
// Group Policy wins over -ExecutionPolicy anyway.
func PSArgs(script string) []string {
	return []string{"-NoProfile", "-NonInteractive", "-Command", script}
}

// PSQuote escapes a value for a single-quoted PowerShell string. PowerShell
// takes the typographic quotes for the plain one, and all of them are allowed in
// a file name: a folder called ‘x’ would have ended the string, and the rest of
// its name would have run as a command.
func PSQuote(s string) string { return psQuotes.Replace(s) }

var psQuotes = strings.NewReplacer(
	"'", "''",
	"\u2018", "\u2018\u2018",
	"\u2019", "\u2019\u2019",
	"\u201a", "\u201a\u201a",
	"\u201b", "\u201b\u201b",
)

// PSTimeout bounds every PowerShell run. None of ours takes more than a few
// seconds; one that does is stuck — on a firewall cmdlet waiting for a service
// that is stopping, as during a shutdown — and was waited on for ever.
const PSTimeout = time.Minute

// PS runs a PowerShell snippet and returns its output. Errors carry the output,
// because "the command failed" without what it said is not a report.
//
// The progress stream is silenced for every script, and that is a bug fix
// rather than tidiness. PowerShell writes progress records — "Preparing modules
// for first use", the per-command bar — to a stream that a non-interactive host
// renders as CLIXML on stderr, and CombinedOutput hands them back mixed into the
// output we parse. One of those records was read as a firewall profile called
// `<Objs Version` and written into the marker; the release then tried to
// restore a profile by that name, the command failed, and a real profile was
// left blocking behind it — a machine whose disconnect left the firewall half
// shut.
func PS(script string) (string, error) { return PSFor(script, PSTimeout) }

// PSFor is PS with a time limit of its own: the elevated release waits on a UAC
// prompt, which waits on a person.
func PSFor(script string, limit time.Duration) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), limit)
	defer cancel()
	cmd := exec.CommandContext(ctx, PowerShell(), PSArgs("$ProgressPreference = 'SilentlyContinue'"+NL+script)...)
	cmd.Env = PSEnv()
	Hide(cmd)
	out, err := cmd.CombinedOutput()
	if ctx.Err() == context.DeadlineExceeded {
		return string(out), fmt.Errorf("PowerShell did not finish within %s", limit)
	}
	if err != nil {
		return string(out), fmt.Errorf("%v: %s", err, PSErrorText(string(out)))
	}
	return string(out), nil
}

// PSEnv is this process's environment for a powershell.exe child: all of it but
// PSModulePath. PowerShell 7 puts its own module folders at the front of that
// variable, and a Vair started from a PowerShell 7 window inherits it. Windows
// PowerShell 5.1 then finds 7's copy of a module such as NetSecurity or
// Microsoft.PowerShell.Security first, fails to load it, and every cmdlet from
// it — the firewall's Get-/New-NetFirewall*, Get-ExecutionPolicy — is "not
// found". Without the variable 5.1 builds its own default path.
func PSEnv() []string {
	env := os.Environ()
	out := make([]string, 0, len(env))
	for _, kv := range env {
		if name, _, ok := strings.Cut(kv, "="); ok && strings.EqualFold(name, "PSModulePath") {
			continue
		}
		out = append(out, kv)
	}
	return out
}

// PSErrorText pulls the readable part out of what PowerShell writes when its
// error stream is redirected: a CLIXML document, several kilobytes of it, with
// the actual message spread across <S S="Error"> fragments and the newlines
// spelled out as _x000D__x000A_. Logged raw, one failed firewall rule filled the
// screen and said nothing; this is the same failure in one line.
func PSErrorText(out string) string {
	out = strings.TrimSpace(out)
	if !strings.Contains(out, "#< CLIXML") {
		return out
	}
	var b strings.Builder
	for _, part := range strings.Split(out, `<S S="Error">`)[1:] {
		frag, _, ok := strings.Cut(part, "</S>")
		if !ok {
			continue
		}
		frag = strings.ReplaceAll(frag, "_x000D__x000A_", " ")
		frag = strings.ReplaceAll(frag, "_x000D_", " ")
		frag = strings.ReplaceAll(frag, "_x000A_", " ")
		if frag = strings.TrimSpace(frag); frag != "" {
			if b.Len() > 0 {
				b.WriteString(" ")
			}
			b.WriteString(frag)
		}
	}
	if b.Len() == 0 {
		return out
	}
	// The tail is PowerShell describing its own stack; the first sentence is
	// what went wrong.
	msg := b.String()
	if i := strings.Index(msg, "+ CategoryInfo"); i > 0 {
		msg = strings.TrimSpace(msg[:i])
	}
	return msg
}
