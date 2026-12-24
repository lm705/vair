//go:build !windows

package core

// uplinkForwards: only Windows ignores what a socket is bound to when it
// forwards. Linux sends sing-box's connections by their mark.
var uplinkForwards = func() (forwards, known bool) { return false, true }
