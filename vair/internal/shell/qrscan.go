package shell

// Scanning a QR from an image FILE is the same work on every platform: a native
// open dialog, a file read, and link's decoder. It used to live in
// qrscan_windows.go, which meant Linux answered "not supported" for a feature
// with nothing platform-specific in it — and Capabilities said QR-from-file was
// available, because that is what the code should have been doing.
//
// Only the SCREEN capture is per-platform (GDI on Windows; on Wayland it needs
// an xdg-desktop-portal handshake this build does not do).

import (
	"os"

	"vair/internal/link"
)

func ScanQRFromFile() (string, error) {
	paths, err := theApp.Dialog.OpenFile().
		SetTitle(T("Select a QR image", "Выберите картинку с QR-кодом")).
		CanChooseFiles(true).
		AddFilter(T("Images", "Картинки")+" (*.png;*.jpg;*.jpeg;*.gif)", "*.png;*.jpg;*.jpeg;*.gif"). // what link decodes
		AddFilter(T("All files", "Все файлы")+" (*.*)", "*.*").
		PromptForMultipleSelection()
	if err != nil || len(paths) == 0 {
		return "", nil // cancelled — not an error the UI should report
	}
	f, err := os.Open(paths[0])
	if err != nil {
		return "", err
	}
	defer f.Close()
	return link.DecodeQR(f)
}
