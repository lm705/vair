package core

import "vair/internal/tunclient"

// lookupsUnderBlock is how a name is asked while a kill-switch block stands with
// no tunnel under it — between two servers. The block lets out the service and
// nothing else, this program included, so the service asks.
func lookupsUnderBlock() (bootstrapWay, bool) {
	if !tunclient.BlockWithoutTunnel() {
		return bootstrapWay{}, false
	}
	return bootstrapWay{https: tunclient.LookupDoH, plain: tunclient.LookupPlain}, true
}
