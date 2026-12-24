//go:build !linux

package core

// lookupsUnderBlock is Linux's: elsewhere a block lets this program out.
func lookupsUnderBlock() (bootstrapWay, bool) { return bootstrapWay{}, false }
