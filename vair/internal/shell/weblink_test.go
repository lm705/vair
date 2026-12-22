package shell

import "testing"

// OpenURL hands its argument to a handler that opens files and programs as
// readily as pages; only web addresses get through.
func TestOnlyWebAddressesAreOpened(t *testing.T) {
	for _, ok := range []string{
		"https://github.com/lm705/vair/releases",
		"http://example.com/a?b=c&d=e",
		"HTTPS://Example.com",
	} {
		if _, got := webLink(ok); !got {
			t.Errorf("%q refused", ok)
		}
	}
	for _, bad := range []string{
		"",
		`C:\Windows\System32\notepad.exe`,
		"C:/Windows/notepad.exe",
		`\\server\share\file.exe`,
		"file:///C:/Windows/notepad.exe",
		"ms-settings:network",
		"mailto:a@b.c",
		"javascript:alert(1)",
		"https://",
		"https:///path",
		"https://exa mple.com",
		"notepad.exe",
	} {
		if _, got := webLink(bad); got {
			t.Errorf("%q accepted", bad)
		}
	}
}
