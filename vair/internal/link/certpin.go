package link

import "strings"

// SkipsCertCheck reports whether a node asks for its server's certificate not
// to be checked and gives nothing to check it against instead.
func SkipsCertCheck(n *Node) bool {
	if n == nil {
		return false
	}
	if sp := n.Stream(); sp != nil {
		return sp.Security == "tls" && sp.AllowInsecure && sp.PinnedCertSHA256 == "" && sp.VerifyCertName == ""
	}
	if n.Kind == KindHTTP || n.Kind == KindSOCKS {
		p := n.Proxy
		return p != nil && p.TLS && p.AllowInsecure
	}
	return false
}

// CertPinOf is the node's pcs= value, or "".
func CertPinOf(n *Node) string {
	if sp := n.Stream(); sp != nil {
		return sp.PinnedCertSHA256
	}
	return ""
}

// ValidCertPins accepts what xray takes for pinnedPeerCertSha256: one or more
// SHA-256 hashes in hexadecimal, comma-separated, with or without colons
// between the bytes. Base64 — which some panels write — is refused by xray,
// so it is refused here, where the reason can be said.
func ValidCertPins(s string) bool {
	parts := strings.Split(s, ",")
	for _, p := range parts {
		h := strings.ReplaceAll(strings.TrimSpace(p), ":", "")
		if len(h) != 64 {
			return false
		}
		for _, c := range h {
			if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F') {
				return false
			}
		}
	}
	return len(parts) > 0
}
