package shell

import (
	"bytes"
	"image"
	"image/color"
	"image/png"
	"strings"
	"testing"

	"vair/core"
)

// The tray says what is going on, not just whether a session is up: a session
// still being checked reads as connecting, and a block with nothing connected
// as blocked.
func TestTrayStateFollowsTheConnection(t *testing.T) {
	for _, tc := range []struct {
		cs   core.ConnState
		want string
	}{
		{core.ConnState{Status: core.ConnConnected}, "connected"},
		{core.ConnState{Status: core.ConnConnected, Checking: true}, "connecting"},
		{core.ConnState{Status: core.ConnConnecting}, "connecting"},
		{core.ConnState{Status: core.ConnDisconnecting}, "disconnecting"},
		{core.ConnState{Status: core.ConnIdle, Blocked: true}, "blocked"},
		{core.ConnState{Status: core.ConnError, Blocked: true}, "blocked"},
		{core.ConnState{Status: core.ConnIdle}, ""},
	} {
		if got := trayState(tc.cs); got != tc.want {
			t.Errorf("%+v: %q, want %q", tc.cs, got, tc.want)
		}
	}
}

// The dot lands in the lower right corner in its colour, and the rest of the
// icon is left as it was.
func TestTrayDotIsDrawn(t *testing.T) {
	src := image.NewRGBA(image.Rect(0, 0, 32, 32))
	for i := range src.Pix {
		src.Pix[i] = 200
	}
	var b bytes.Buffer
	if err := png.Encode(&b, src); err != nil {
		t.Fatal(err)
	}
	green := color.RGBA{63, 185, 80, 255}
	img, err := png.Decode(bytes.NewReader(withDot(b.Bytes(), green)))
	if err != nil {
		t.Fatal(err)
	}
	if got := color.RGBAModel.Convert(img.At(24, 24)).(color.RGBA); got != green {
		t.Errorf("dot centre is %v", got)
	}
	if got := color.RGBAModel.Convert(img.At(4, 4)).(color.RGBA); got.R != 200 {
		t.Errorf("icon corner changed to %v", got)
	}
}

// A name is shown in the menu as it is written, and no wider than a menu can be.
func TestTrayLabel(t *testing.T) {
	if got, want := trayLabel("A"+menuMnemonic+"B"), "A"+menuMnemonic+menuMnemonic+"B"; got != want {
		t.Errorf("%q, want %q", got, want)
	}
	long := strings.Repeat("я", 200)
	if got := []rune(trayLabel(long)); len(got) != trayLabelMax || got[len(got)-1] != '…' {
		t.Errorf("a name of 200 characters is shown in %d", len(got))
	}
}
