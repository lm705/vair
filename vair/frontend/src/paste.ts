// What a paste holds: configurations, subscription links, or nothing of ours.

export const NOTHING_TO_PASTE = 'The clipboard has no configs or subscription links'

function containsNodeURL(text: string): boolean {
  if (!text) return false
  // socks5 before socks so the alternation cannot match the shorter one first.
  // http(s) is not here: it is a subscription far more often than a proxy, and
  // isProxyLink tells which.
  return /(vair-json|vless|vmess|trojan|ss|hysteria2|hysteria|hy2|tuic|anytls|wireguard|wg|socks5|socks):\/\//i.test(text)
}

// isProxyLink reports whether an http(s) link is an HTTP proxy rather than a
// subscription: a host and a port with no path, and either a login or a port
// the web is not served on. The rule is the importer's own (internal/link
// looksLikeHTTPProxyLink) and has to stay it: what is taken for a proxy here is
// handed to the importer as a configuration.
function isProxyLink(link: string): boolean {
  const m = /^https?:\/\/([^/?#]+)\/?(?:\?([^#]*))?(?:#.*)?$/i.exec(link)
  if (!m) return false
  if ((m[2] || '').split('&').some((kv) => kv && !/^(security|sni|allowInsecure|tls)(=|$)/.test(kv))) return false
  const at = m[1].lastIndexOf('@')
  const port = /^(?:\[[^\]]+\]|[^:]+):(\d{1,5})$/.exec(m[1].slice(at + 1))
  if (!port || +port[1] < 1 || +port[1] > 65535) return false
  return at > 0 || (port[1] !== '80' && port[1] !== '443')
}

// allProxyLinks: a list of HTTP proxies, one to a line, is configurations.
function allProxyLinks(text: string): boolean {
  const lines = sourceLines(text)
  return lines.length > 0 && lines.every((l) => isProxyLink(l.split(/\s+/)[0]))
}

// subURLsIn returns every http(s) link in the text, one per line — so pasting a
// whole list of subscriptions adds them all. Every non-blank line has to BEGIN
// with a link, and the answer is [] otherwise: mixed content is configs, not a
// source list, so a config body that merely contains a URL never lands here.
//
// What follows the link on its line is ignored rather than fatal. Lists are
// copied out of chats and READMEs with a comment, a count or a stray word after
// the address, and refusing the whole paste over one of them threw away
// nineteen good links to punish the twentieth — silently, because a paste that
// yields neither sources nor configs does nothing at all.
export function subURLsIn(text: string): string[] {
  const lines = sourceLines(text)
  if (lines.length === 0 || allProxyLinks(text)) return []
  const urls: string[] = []
  for (const l of lines) {
    const link = l.split(/\s+/)[0]
    if (!/^https?:\/\/\S+$/i.test(link)) return []
    if (!urls.includes(link)) urls.push(link)
  }
  return urls
}

function sourceLines(text: string): string[] {
  return (text || '')
    .split(/[\r\n]+/)
    .map((l) => l.trim())
    .filter(Boolean)
}

// Whether any of those lines carried something after the link, so a paste can
// say what it left out instead of quietly keeping half of what was written.
export function subURLsHadExtra(text: string): boolean {
  return sourceLines(text).some((l) => /\s/.test(l))
}

export function pasteworthy(text: string): boolean {
  if (!text) return false
  if (containsNodeURL(text) || allProxyLinks(text)) return true
  if (subURLsIn(text).length > 0) return true
  // A JSON configuration: an outbound, a whole xray / sing-box config, or an
  // array of them. The backend decides what in it is a server.
  if (/^\s*[[{]/.test(text) && /"(protocol|type|outbounds)"\s*:/.test(text)) return true
  // A Clash / mihomo document: a top-level "proxies:" list (internal/link/clash.go).
  if (/^proxies\s*:/m.test(text)) return true
  // base64-encoded subscription body
  const t = text.trim()
  return t.length > 50 && /^[A-Za-z0-9+/=_\r\n-]+$/.test(t)
}
