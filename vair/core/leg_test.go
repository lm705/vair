package core

// legTo is a session's forwarders in front of an engine on one port.
func legTo(port int) *legSwitch {
	l := newLeg("test")
	l.http, l.socks = port, port
	return newLegSwitch(l)
}
