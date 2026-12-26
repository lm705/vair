package phone

import (
	"encoding/json"
	"net/netip"
	"slices"
)

// Info is one network as the app describes it.
type Info struct {
	Name      string   `json:"name"`
	Index     int      `json:"index"`
	MTU       int      `json:"mtu"`
	Type      string   `json:"type"` // wifi, cellular, ethernet or other
	Metered   bool     `json:"metered"`
	Addresses []string `json:"addresses"` // address/length
	DNS       []string `json:"dns"`
	Gateways  []string `json:"gateways"`

	// PrivateDNS is the server the user has given Android for all names, if any.
	PrivateDNS string `json:"privateDns"`
}

// Networks are the networks the phone has now, without the tunnel.
func (p *Phone) Networks() ([]Info, error) {
	text, err := p.app.Networks()
	if err != nil {
		return nil, err
	}
	var out []Info
	return out, json.Unmarshal([]byte(text), &out)
}

// HasIPv6 says whether the network the phone is on gives it an IPv6 address that
// leads out.
func (p *Phone) HasIPv6() bool {
	nets, _ := p.Networks()
	index := p.Network().Index
	for _, n := range nets {
		for _, text := range n.Addresses {
			a, err := netip.ParsePrefix(text)
			if err == nil && n.Index == index && a.Addr().Is6() && a.Addr().IsGlobalUnicast() && !a.Addr().IsPrivate() {
				return true
			}
		}
	}
	return false
}

// DNS are the resolvers of the network the phone is on.
func (p *Phone) DNS() []string { return p.Now().DNS }

// Now is the network the phone is on, as the app describes it; nothing is in it
// when there is none.
func (p *Phone) Now() Info {
	index := p.Network().Index
	nets, err := p.Networks()
	if err != nil {
		p.Log("error", "the phone's networks: %v", err)
	}
	for _, n := range nets {
		if n.Index == index {
			return n
		}
	}
	return Info{}
}

// LocalAddresses are the phone's own addresses in the networks where other
// devices can reach it: a Wi-Fi it is on, or one it makes. Those of a mobile
// operator are none of them, and one that is not private is left out whatever the
// app says.
func (p *Phone) LocalAddresses() ([]netip.Addr, error) {
	text, err := p.app.LocalAddresses()
	if err != nil {
		return nil, err
	}
	var all []netip.Addr
	if err := json.Unmarshal([]byte(text), &all); err != nil {
		return nil, err
	}
	return slices.DeleteFunc(all, func(a netip.Addr) bool { return !a.Is4() || !Near(a) }), nil
}

// Near says whether an address can be of the phone's network. The tests have
// their own.
var Near = netip.Addr.IsPrivate

// Owner is the number of the app that has a connection, -1 when the system does
// not say.
func (p *Phone) Owner(network string, from, to netip.AddrPort) int32 {
	if !from.IsValid() || !to.IsValid() {
		return -1
	}
	return p.app.Owner(network, from.String(), to.String())
}
