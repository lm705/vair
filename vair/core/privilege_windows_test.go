package core

import (
	"os/exec"
	"strings"
	"testing"

	"vair/helper/winsys"
	"vair/internal/osutil"
)

// The script that starts Vair as administrator parses as PowerShell with a
// folder name that has quotes in it, and names the program once. It is parsed
// and not run: running it asks for administrator rights.
func TestTheElevationScriptParses(t *testing.T) {
	const exe = `C:\It's $here\Vair.exe`
	script := elevateScript(4242, exe)
	quoted := "'" + strings.ReplaceAll(script, "'", "''") + "'"
	cmd := exec.Command("powershell.exe", winsys.PSArgs(
		"$e=$null; $t=$null; $a=[System.Management.Automation.Language.Parser]::ParseInput("+quoted+",[ref]$t,[ref]$e); "+
			"if($e.Count){ $e[0].Message; exit 1 }; "+
			"$a.FindAll({param($n) $n -is [System.Management.Automation.Language.StringConstantExpressionAst] -and $n.Value -like '*Vair.exe'},$true) | %{ $_.Value }")...)
	osutil.PrepareProc(cmd)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if got := strings.TrimSpace(string(out)); got != exe {
		t.Errorf("the script starts %q, want %q", got, exe)
	}
}
