package enginecfg

import (
	"strings"
	"testing"
)

func TestRuleOrderIsValidated(t *testing.T) {
	for _, in := range [][]string{nil, {"block"}, {"block", "block", "proxy"}, {"block", "direct", "nope"}, {"block", "direct", "proxy", "x"}} {
		if got := validRuleOrder(in); strings.Join(got, ",") != "block,direct,proxy" {
			t.Errorf("%v read as %v, want the default", in, got)
		}
	}
	if got := validRuleOrder([]string{" Proxy", "BLOCK", "direct"}); strings.Join(got, ",") != "proxy,block,direct" {
		t.Errorf("got %v", got)
	}
}
