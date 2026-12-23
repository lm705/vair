package core

import "vair/internal/tunclient"

func testWithoutService() {
	tunclient.SetInstalledForTest(false)
	sweepsOff = true
}
