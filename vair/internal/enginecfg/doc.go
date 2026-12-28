// Package enginecfg makes the configurations xray and sing-box run from: which
// engine carries a server, the way to it, the routing, the DNS and the tunnel.
//
// A configuration is a function of its arguments. Options is what the settings
// decide about any configuration, a test's included; Session is everything a
// connection's is built from besides the servers. The caller fills them once
// (core, engineconfig.go) and the builders, methods on the two, read nothing
// else: no settings, no state of the program, no network. The files they do
// read are the rule sets and lists whose paths the Session names.
//
//	Options.XrayTest, SingboxTest     a ping's or a speed test's
//	Session.Xray, SingboxProxy        a proxy session's
//	Session.HybridTUN, BehindTUN      a tunnel, and the engine behind it
//	Session.SingboxTUN                the two in one process, for the phone
//	Session.ChainUpstream, …          a chain that needs both engines
//
// The user's own routing rules are read here too (routing_rules.go,
// rules_json.go), since what a rule means is what the engines are told.
package enginecfg
