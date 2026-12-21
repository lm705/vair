package winsys

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
)

// Folders a privileged process runs programs from.
//
// The helper service runs sing-box and winws2 as SYSTEM, and an elevated
// portable copy runs its engines as an administrator. Whoever can change one of
// those files — or rename its folder away and put another in its place — gets
// those rights. So such a folder belongs to administrators, and nothing above
// it lets anyone else move it.

// TrustedInstallerSID is NT SERVICE\TrustedInstaller, the owner of most of
// Windows' own folders.
const TrustedInstallerSID = "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464"

// Rights that change what a file runs, or let it be replaced.
const (
	fileWriteData   = 0x0002 // a file's bytes; a folder's new files
	fileAppendData  = 0x0004 // a file's end; a folder's new folders
	fileDeleteChild = 0x0040 // a folder's entries, whatever they allow
	rightDelete     = 0x00010000
	rightWriteDAC   = 0x00040000
	rightWriteOwner = 0x00080000

	genericAll   = 0x10000000
	genericWrite = 0x40000000

	fileAllAccess = 0x001F01FF // FILE_ALL_ACCESS

	// TargetRights must not be held by others on the folder itself, the files
	// in it, or its subfolders.
	TargetRights = fileWriteData | fileAppendData | fileDeleteChild | rightDelete | rightWriteDAC | rightWriteOwner
	// AncestorRights must not be held by others on any folder above it: with
	// them the folder can be renamed away and another put in its place.
	// Creating a new folder beside it (C:\ allows that) is harmless.
	AncestorRights = fileDeleteChild | rightDelete | rightWriteDAC | rightWriteOwner
)

// ProtectDir gives dir to the administrators and the permissions sddl
// describes, protected from what its parent would pass down; the folders and
// files inside inherit them. A junction or link is refused: the permissions
// would land wherever it points.
func ProtectDir(dir, sddl string) error {
	if fi, err := os.Lstat(dir); err != nil {
		return err
	} else if fi.Mode()&os.ModeSymlink != 0 || fi.Mode()&os.ModeIrregular != 0 {
		return fmt.Errorf("%s is a link, not a folder", dir)
	}
	attrs, err := windows.GetFileAttributes(windows.StringToUTF16Ptr(dir))
	if err == nil && attrs&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
		return fmt.Errorf("%s is a link, not a folder", dir)
	}
	sd, err := windows.SecurityDescriptorFromString(sddl)
	if err != nil {
		return err
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		return err
	}
	admins, err := windows.CreateWellKnownSid(windows.WinBuiltinAdministratorsSid)
	if err != nil {
		return err
	}
	err = windows.SetNamedSecurityInfo(dir, windows.SE_FILE_OBJECT,
		windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION,
		admins, nil, dacl, nil)
	if err == nil {
		return nil
	}
	// A token that may not hand the folder to the administrators still sets
	// the permissions; whether the owner is one to trust, the check that
	// follows says.
	return windows.SetNamedSecurityInfo(dir, windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, dacl, nil)
}

// ChangeableByOthers says why someone other than SYSTEM and the
// administrators could change path or swap it for another — "" when nobody
// can. path itself is held to TargetRights, every folder above it to
// AncestorRights. Missing files are not an answer either way: the caller names
// the ones that matter.
func ChangeableByOthers(path string) string {
	path = filepath.Clean(path)
	if why := changeable(path, TargetRights, false); why != "" {
		return why
	}
	for dir := filepath.Dir(path); ; dir = filepath.Dir(dir) {
		root := filepath.Dir(dir) == dir
		if why := changeable(dir, AncestorRights, root); why != "" {
			return why
		}
		if root {
			return ""
		}
	}
}

func changeable(path string, rights uint32, root bool) string {
	sd, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT,
		windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		if errors.Is(err, windows.ERROR_FILE_NOT_FOUND) || errors.Is(err, windows.ERROR_PATH_NOT_FOUND) {
			return ""
		}
		return path + ": its permissions cannot be read (" + err.Error() + ")"
	}
	if root {
		// A drive's root cannot be renamed or deleted, whoever may.
		rights &^= rightDelete
	}
	if why := ChangeableIn(sd, rights); why != "" {
		return path + ": " + why
	}
	return ""
}

// ChangeableIn reads one security descriptor: "" when only trusted accounts
// own it or hold any of rights on it.
func ChangeableIn(sd *windows.SECURITY_DESCRIPTOR, rights uint32) string {
	owner, _, err := sd.Owner()
	if err != nil || owner == nil {
		return "it has no owner"
	}
	if !trustedSID(owner) {
		return "it belongs to " + accountName(owner)
	}
	dacl, _, err := sd.DACL()
	if err != nil || dacl == nil {
		return "it has no permissions, so anyone may change it"
	}
	for i := uint32(0); i < uint32(dacl.AceCount); i++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if windows.GetAce(dacl, i, &ace) != nil || ace == nil {
			continue
		}
		// Allowed and allowed-with-a-condition; denials only take away.
		if t := ace.Header.AceType; t != windows.ACCESS_ALLOWED_ACE_TYPE && t != 9 {
			continue
		}
		if ace.Header.AceFlags&windows.INHERIT_ONLY_ACE != 0 {
			continue // passed down to what is created inside, not held here
		}
		sid := (*windows.SID)(unsafe.Pointer(&ace.SidStart))
		if trustedSID(sid) || placeholderSID(sid) {
			continue
		}
		if granted := fileRights(uint32(ace.Mask)) & rights; granted != 0 {
			return accountName(sid) + " may " + rightWords(granted)
		}
	}
	return ""
}

// fileRights spells the generic rights out as a file's.
func fileRights(m uint32) uint32 {
	if m&genericAll != 0 {
		m |= fileAllAccess
	}
	if m&genericWrite != 0 {
		m |= windows.FILE_GENERIC_WRITE
	}
	return m
}

func rightWords(m uint32) string {
	var w []string
	if m&(fileWriteData|fileAppendData) != 0 {
		w = append(w, "write")
	}
	if m&(fileDeleteChild|rightDelete) != 0 {
		w = append(w, "delete or rename")
	}
	if m&rightWriteDAC != 0 {
		w = append(w, "change the permissions")
	}
	if m&rightWriteOwner != 0 {
		w = append(w, "take ownership")
	}
	return strings.Join(w, ", ")
}

func trustedSID(sid *windows.SID) bool {
	if sid.IsWellKnown(windows.WinLocalSystemSid) || sid.IsWellKnown(windows.WinBuiltinAdministratorsSid) {
		return true
	}
	return sid.String() == TrustedInstallerSID
}

// placeholderSID: CREATOR OWNER and CREATOR GROUP stand for whoever creates
// a file inside and grant nothing here; OWNER RIGHTS is the owner, already
// judged.
func placeholderSID(sid *windows.SID) bool {
	switch sid.String() {
	case "S-1-3-0", "S-1-3-1", "S-1-3-4":
		return true
	}
	return false
}

func accountName(sid *windows.SID) string {
	if account, domain, _, err := sid.LookupAccount(""); err == nil {
		if domain != "" {
			return domain + `\` + account
		}
		return account
	}
	return sid.String()
}
