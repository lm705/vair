// Checks for the DNS servers people type in themselves. The program reads them
// again (internal/enginecfg dnsaddr.go) and falls back to its default for one it
// cannot use; the fields say so before that. test/dns.test.ts holds both to the
// same answers.

// isIPAddress accepts an IPv4 or IPv6 address and nothing else, as Go reads
// them (net.ParseIP): 999.1.1.1 and 010.0.0.1 are not addresses.
export function isIPAddress(s: string): boolean {
  if (/^(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(\.(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}$/.test(s)) return true
  if (!s.includes(':') || !/^[0-9a-f:.]+$/i.test(s)) return false
  try {
    new URL('http://[' + s + ']/')
    return true
  } catch {
    return false
  }
}

const portOK = (p: string) => +p >= 1 && +p <= 65535

// bracketed: an IPv6 address the way it is written where a port may follow.
const bracketed = (h: string) => /^\[.+\]$/.test(h) && isIPAddress(h.slice(1, -1))

// hostAddress: an address where a port may follow, with one or without.
function hostAddress(h: string): boolean {
  const m = /^(.*?)(?::(\d{1,5}))?$/.exec(h)
  if (m && m[2] && !portOK(m[2])) return false
  const host = m && m[2] && !isIPAddress(h) ? m[1] : h
  return host.includes(':') ? bracketed(host) : isIPAddress(host)
}

// hostName: a host name, with a port or without. One made of digits alone is an
// address with a mistake in it.
function hostName(v: string): boolean {
  const m = /^([a-z0-9_-]+(?:\.[a-z0-9_-]+)*)\.?(?::(\d{1,5}))?$/i.exec(v)
  return !!m && !/^[\d.]+$/.test(m[1]) && (!m[2] || portOK(m[2]))
}

// The scheme and the host of a server written as an address of a page. The
// browser's own URL would read 010.0.0.1 as 8.0.0.1.
const urlParts = (v: string) => /^([a-z0-9]+):\/\/([^/?#@\s]+)(?:[/?#]\S*)?$/i.exec(v)

// publicIPv6: a server at an IPv6 address outside this computer and its local
// network. With IPv6 blocked the program does not ask one past the tunnel
// (PublicIPv6 in dnsaddr.go).
export function publicIPv6(v: string): boolean {
  const u = urlParts(v)
  const h = u ? u[2] : v
  const a = isIPAddress(h) ? h : (/^\[(.+)\](:\d+)?$/.exec(h)?.[1] ?? '')
  if (!a.includes(':') || !isIPAddress(a)) return false
  // The browser writes the address in its short form.
  const s = new URL('http://[' + a + ']/').hostname.slice(1, -1)
  return !/^(::1?$|::ffff:|f[cdf][0-9a-f]{2}:|fe[89ab][0-9a-f]:)/.test(s)
}

// refusedIPv6: such a server under the IPv6 setting as stored; empty is the
// default, blocked.
export const refusedIPv6 = (v: string, mode?: string) => (mode || 'blocked') === 'blocked' && publicIPv6(v)

// dohAddress: an IP address, or an https URL whose host is one ("DNS for these
// sites": BypassDoH).
export function dohAddress(v: string): boolean {
  if (isIPAddress(v) || bracketed(v)) return true
  const u = urlParts(v)
  return !!u && u[1].toLowerCase() === 'https' && hostAddress(u[2])
}

// directDNS: the same, and a plain address may have a port (DirectDNS).
export function directDNS(v: string): boolean {
  return dohAddress(v) || hostAddress(v.replace(/^udp:\/\//i, ''))
}

// remoteDNS: an address, a name, or either with the way it is asked
// (ParseDNSServer).
export function remoteDNS(v: string): boolean {
  if (isIPAddress(v) || hostAddress(v)) return true
  if (!v.includes('://')) return hostName(v)
  const u = urlParts(v)
  return !!u && /^(udp|tcp|tls|https|h3|quic)$/i.test(u[1]) && (hostAddress(u[2]) || hostName(u[2]))
}
