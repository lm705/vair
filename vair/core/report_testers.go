//go:build testers

package core

// testerBuild: this build is one of the 3.0.0 test builds, with the testers'
// report button (report.go). Set by the "testers" build tag, which a release
// build is made without.
const testerBuild = true
