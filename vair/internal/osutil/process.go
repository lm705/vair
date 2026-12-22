package osutil

import "time"

// killTreeGrace is how long KillTree waits for a child to exit on its own
// before escalating. The engines close their tunnel on the way out, so give
// them a moment — but not so long that disconnecting feels stuck.
const killTreeGrace = 1500 * time.Millisecond
