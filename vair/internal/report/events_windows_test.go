package report

import (
	"strings"
	"testing"
)

// The event log's records, as wevtapi renders them: positional values for an
// application crash, named ones for the service manager and Defender.
func TestParseWinEvent(t *testing.T) {
	crash := `<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><Provider Name='Application Error'/><EventID Qualifiers='0'>1000</EventID><TimeCreated SystemTime='2026-12-16T10:20:30.1234567Z'/></System>
	<EventData><Data>sing-box.exe</Data><Data>1.14.8.0</Data><Data>6750a1b2</Data><Data>ntdll.dll</Data><Data>10.0.19041.5794</Data><Data>a1b2c3d4</Data><Data>c0000005</Data><Data>000000000003f1a2</Data><Data>1f2c</Data><Data>01db4f</Data><Data>C:\Program Files\Vair\bin\sing-box.exe</Data><Data>C:\Windows\SYSTEM32\ntdll.dll</Data><Data>id</Data></EventData></Event>`
	e, err := parseWinEvent(crash)
	if err != nil || e.provider != "Application Error" || e.id != 1000 || e.at.IsZero() {
		t.Fatalf("%+v %v", e, err)
	}
	if !reportVairExes[strings.ToLower(e.get("AppName", 0))] || e.get("ModuleName", 3) != "ntdll.dll" || e.get("ExceptionCode", 6) != "c0000005" {
		t.Errorf("values %q", e.vals)
	}
	def := `<Event><System><Provider Name='Microsoft-Windows-Windows Defender'/><EventID>1117</EventID><TimeCreated SystemTime='2026-12-16T10:20:30Z'/></System>
	<EventData><Data Name='Threat Name'>HackTool:Win64/Zapret</Data><Data Name='Path'>file:_C:\Program Files\Vair\bin\winws2.exe</Data><Data Name='Detection User'>PC\anna</Data><Data Name='Action Name'>Quarantine</Data></EventData></Event>`
	e, _ = parseWinEvent(def)
	if e.get("Threat Name", -1) != "HackTool:Win64/Zapret" || !reportMentionsAny(e.get("Path", -1), reportVairWords) {
		t.Errorf("defender %+v", e.named)
	}
}

func TestDefenderFiles(t *testing.T) {
	got := defenderFiles(`file:_C:\Program Files\Vair\Vair.exe; process:_pid:8408,ProcessStart:1; regkey:_HKLM\SOFTWARE\X; file:_C:\Windows\System32\Tasks\VairShow->(UTF-16LE)`)
	if got != `C:\Program Files\Vair\Vair.exe, C:\Windows\System32\Tasks\VairShow` {
		t.Errorf("got %q", got)
	}
}
