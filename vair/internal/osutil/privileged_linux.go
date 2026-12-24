package osutil

import "os"

// Privileged reports whether this process can create a TUN device and rewrite
// routes. Under the planned architecture the GUI deliberately runs unprivileged
// and hands that work to a helper daemon, so this normally answers false — and
// that is correct, not a defect. It stays because running the whole app as root
// is a thing users do, and the answer should be truthful when they do.
func Privileged() bool { return os.Geteuid() == 0 }
