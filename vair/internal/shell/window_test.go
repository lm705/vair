package shell

import "testing"

// The AUTO panel asks for 620×760. On a laptop whose work area is smaller than
// that, the window it got was taller than the desktop and its own close button
// sat below the bottom edge.
func TestAPanelNeverOpensLargerThanTheScreen(t *testing.T) {
	workW, workH := workAreaDIP()
	w, h := PanelWindowSize(620, 760)
	if int32(w) > workW || int32(h) > workH {
		t.Errorf("panel %dx%d does not fit a work area of %dx%d", w, h, workW, workH)
	}
	if w > 620 || h > 760 {
		t.Errorf("panel %dx%d is larger than it asked for", w, h)
	}
	// A screen with room to spare gives the panel exactly what it wanted.
	if workW > 700 && workH > 820 && (w != 620 || h != 760) {
		t.Errorf("panel %dx%d on a %dx%d work area, want its natural size", w, h, workW, workH)
	}
	// And it never collapses to nothing, whatever it is asked for.
	if w, h := PanelWindowSize(10, 10); w < 320 || h < 320 {
		t.Errorf("panel %dx%d, want a floor it can still be used at", w, h)
	}
}
