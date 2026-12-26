package winsys

import (
	"path/filepath"
	"strings"

	"golang.org/x/sys/windows"
)

// RealPath is path with its junctions, symbolic links and substituted drives
// resolved and its short names written out. Windows names a program started by
// it the same way; started by another path, the links are resolved and the
// short names stay. filepath.EvalSymlinks leaves junctions and such drives as
// they are. A file that is not there yet is named by its folder; a path Windows
// cannot resolve comes back unchanged.
func RealPath(path string) string {
	if path == "" {
		return ""
	}
	if p := finalPath(path); p != "" {
		return p
	}
	if dir := finalPath(filepath.Dir(path)); dir != "" {
		return filepath.Join(dir, filepath.Base(path))
	}
	return path
}

// SamePath reports whether two paths lead to one file.
func SamePath(a, b string) bool {
	if a == "" || b == "" {
		return false
	}
	return strings.EqualFold(filepath.Clean(a), filepath.Clean(b)) || strings.EqualFold(RealPath(a), RealPath(b))
}

// finalPath is what Windows calls the file or folder at path, or "".
func finalPath(path string) string {
	name, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return ""
	}
	// No access asked for: enough to be told the name. The flag is for folders.
	h, err := windows.CreateFile(name, 0, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
		nil, windows.OPEN_EXISTING, windows.FILE_FLAG_BACKUP_SEMANTICS, 0)
	if err != nil {
		return ""
	}
	defer windows.CloseHandle(h) //nolint:errcheck
	buf := make([]uint16, windows.MAX_LONG_PATH)
	n, err := windows.GetFinalPathNameByHandle(h, &buf[0], uint32(len(buf)), 0)
	if err != nil || n == 0 || int(n) >= len(buf) {
		return ""
	}
	p := windows.UTF16ToString(buf[:n])
	if rest, ok := strings.CutPrefix(p, `\\?\UNC\`); ok {
		return `\\` + rest
	}
	return strings.TrimPrefix(p, `\\?\`)
}
