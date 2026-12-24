// Package link reads and writes what people pass around as a configuration:
// share links of every protocol Vair knows, raw xray and sing-box JSON
// outbounds, Clash documents, QR codes.
//
// ParseNode turns a link into a Node, FormToURL and ConfigToForm go between a
// link and the edit form, DedupKey says whether two links are the same server.
// What is made of a Node — the engines' configurations — is not here: the
// package knows nothing of the settings, the session or the engines' state.
package link
