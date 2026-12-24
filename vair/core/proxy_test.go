package core

import (
	"testing"
	"vair/internal/link"
)

// Both engines have to be able to dial one.
func TestProxyOutboundsAreBuilt(t *testing.T) {
	n, err := link.ParseNode("socks://u:p@1.2.3.4:1080#x")
	if err != nil {
		t.Fatal(err)
	}
	x := xrayOutboundForNode(n)
	if x == nil || x["protocol"] != "socks" {
		t.Errorf("xray outbound = %#v", x)
	}
	sb := singboxOutboundForNode(n)
	if sb == nil || sb["type"] != "socks" || sb["username"] != "u" {
		t.Errorf("sing-box outbound = %#v", sb)
	}
}
