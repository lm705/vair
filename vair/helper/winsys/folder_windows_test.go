package winsys

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/windows"
)

func sdOf(t *testing.T, sddl string) *windows.SECURITY_DESCRIPTOR {
	t.Helper()
	sd, err := windows.SecurityDescriptorFromString(sddl)
	if err != nil {
		t.Fatalf("%s: %v", sddl, err)
	}
	return sd
}

func TestChangeableInReadsWhoMayChangeIt(t *testing.T) {
	cases := []struct {
		name   string
		sddl   string
		rights uint32
		want   string // "" or a piece of the answer
	}{
		// Program Files\Vair as the installer leaves it.
		{"program files", "O:BAD:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;BU)(A;OICI;FA;;;" + TrustedInstallerSID + ")(A;OICIIO;GA;;;CO)", TargetRights, ""},
		{"owned by TrustedInstaller", "O:" + TrustedInstallerSID + "D:(A;;FA;;;SY)(A;;0x1200a9;;;BU)", TargetRights, ""},
		{"users may write", "O:BAD:(A;OICI;FA;;;BA)(A;OICI;0x1301bf;;;BU)", TargetRights, "may write"},
		{"authenticated users modify", "O:BAD:(A;OICI;0x1301bf;;;AU)", TargetRights, "may write"},
		{"generic write", "O:BAD:(A;;GW;;;WD)", TargetRights, "may write"},
		{"generic all", "O:BAD:(A;;GA;;;BU)", AncestorRights, "delete or rename"},
		{"owned by a user", "O:BUD:(A;;FA;;;BA)", TargetRights, "it belongs to"},
		{"no permissions", "O:BA", TargetRights, "anyone may change it"},
		// C:\ — users may make new folders in it, which is harmless above us.
		{"drive root", "O:" + TrustedInstallerSID + "D:(A;OICI;FA;;;BA)(A;OICI;FA;;;SY)(A;OICI;0x1200a9;;;BU)(A;;0x4;;;AU)(A;OICIIO;SDGXGWGR;;;AU)", AncestorRights, ""},
		// The same folder as a target: adding folders to it is not harmless.
		{"drive root as target", "O:" + TrustedInstallerSID + "D:(A;;0x4;;;AU)", TargetRights, "may write"},
		{"inherit-only grants nothing here", "O:BAD:(A;OICIIO;FA;;;BU)", TargetRights, ""},
		{"creator owner is a placeholder", "O:BAD:(A;;FA;;;CO)", TargetRights, ""},
		{"a deny takes away only", "O:BAD:(D;;FA;;;BU)(A;;FA;;;BA)", TargetRights, ""},
		{"delete child above", "O:BAD:(A;;0x40;;;BU)", AncestorRights, "delete or rename"},
		{"permissions above", "O:BAD:(A;;WD;;;BU)", AncestorRights, "change the permissions"},
	}
	for _, c := range cases {
		got := ChangeableIn(sdOf(t, c.sddl), c.rights)
		switch {
		case c.want == "" && got != "":
			t.Errorf("%s: got %q, want nobody", c.name, got)
		case c.want != "" && !strings.Contains(got, c.want):
			t.Errorf("%s: got %q, want %q", c.name, got, c.want)
		}
	}
}

// A folder in the user's profile belongs to the user: the check says so,
// naming the folder.
func TestChangeableByOthersFindsTheUsersOwnFolder(t *testing.T) {
	dir := t.TempDir()
	exe := filepath.Join(dir, "sing-box.exe")
	if err := os.WriteFile(exe, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	why := ChangeableByOthers(exe)
	if why == "" {
		t.Fatalf("%s reported as safe", exe)
	}
	if !strings.Contains(strings.ToLower(why), strings.ToLower(filepath.VolumeName(dir))) {
		t.Errorf("the answer does not name the place: %q", why)
	}
}

func TestProtectDirRefusesALink(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "target")
	link := filepath.Join(dir, "link")
	if err := os.Mkdir(target, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, link); err != nil {
		t.Skip("cannot make a link here:", err)
	}
	if err := ProtectDir(link, "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)"); err == nil {
		t.Fatal("a link was protected")
	}
}
