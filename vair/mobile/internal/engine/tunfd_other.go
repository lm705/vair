//go:build !linux

package engine

// takeTun is for the tunnel of a phone; elsewhere the package only runs its
// tests.
func takeTun(int) (string, int, error) { return "", 0, errNotHere }

func closeTun(int) {}
