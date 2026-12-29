package client

import (
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"time"

	"vair/internal/enginecfg"
	"vair/mobile/internal/leaks"
	"vair/mobile/internal/phone"
)

var errNoConnection = errors.New("not connected")

// leaksView is what the last search for leaks has found, for as long as the
// connection it looked at is there.
type leaksView struct {
	At    int64           `json:"at"` // Unix time
	Found []leaks.Finding `json:"found"`

	network phone.Network
}

// CheckLeaks looks for what gets out of the phone around the VPN, for the user who
// wants to know. blocked says that Android itself refuses connections without it.
func (c *Client) CheckLeaks(blocked bool) error {
	used, wish := c.opened.Load(), c.wish.Load()
	if used == nil || wish == nil || c.up.Load() == nil {
		return errNoConnection
	}
	c.mu.Lock()
	ctx := c.errands
	c.mu.Unlock()
	network, now := c.phone.Network(), c.phone.Now()
	ways := leaks.Ways{
		Server: used.Dial, Direct: used.Direct, Name: wish.Name, PrivateDNS: now.PrivateDNS,
		PastIPv6: wish.IPv6 == enginecfg.IPv6Direct, Interface: network.Name, Blocked: blocked,
	}
	for _, a := range now.Addresses {
		if at, err := netip.ParsePrefix(a); err == nil {
			ways.Own = append(ways.Own, at.Addr())
		}
	}
	for _, g := range now.Gateways {
		if at, err := netip.ParseAddr(g); err == nil && at.Is4() {
			ways.Near = at
		}
	}
	found := leaks.Check(ctx, ways)
	c.phone.Log("info", "leaks: %s", verdicts(found))
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.opened.Load() != used || ctx.Err() != nil {
		return errNoConnection // the one it was about is gone
	}
	c.tally.leaks = &leaksView{time.Now().Unix(), found, network}
	return nil
}

// verdicts are the findings without an address.
func verdicts(found []leaks.Finding) string {
	out := make([]string, len(found))
	for i, f := range found {
		out[i] = fmt.Sprintf("%s %s", f.What, f.Verdict)
		if f.Why != "" {
			out[i] += " (" + f.Why + ")"
		}
	}
	return strings.Join(out, ", ")
}
