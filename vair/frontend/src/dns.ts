// Checks for the DNS servers people type in themselves. The program reads them
// again (internal/enginecfg dnsaddr.go) and falls back to its default for one it
// cannot use; the fields say so before that.

// ipAddress: an IPv4 or IPv6 address, in brackets or not.
function ipAddress(h: string): boolean {
  const v = h.replace(/^\[|\]$/g, '')
  return /^(\d{1,3}\.){3}\d{1,3}$/.test(v) || (/^[0-9a-f:.]+$/i.test(v) && v.split(':').length > 2)
}

// dohAddress: an IP address, or an https URL whose host is one ("DNS for these
// sites": BypassDoH).
export function dohAddress(v: string): boolean {
  if (ipAddress(v)) return true
  try {
    const u = new URL(v)
    return u.protocol === 'https:' && ipAddress(u.hostname)
  } catch {
    return false
  }
}

// directDNS: the same, and a plain address may have a port (DirectDNS).
export function directDNS(v: string): boolean {
  return dohAddress(v) || plainWithPort(v)
}

// remoteDNS: an address, a name, or either with the way it is asked
// (ParseDNSServer).
export function remoteDNS(v: string): boolean {
  if (ipAddress(v) || plainWithPort(v)) return true
  if (!v.includes('://')) return /^[a-z0-9.-]+(:\d{1,5})?$/i.test(v)
  // The browser's URL reads a host only for the schemes it knows.
  const m = /^(udp|tcp|tls|https|h3|quic):\/\/([^/]+)(\/.*)?$/i.exec(v)
  if (!m) return false
  try {
    return !!new URL('https://' + m[2]).hostname
  } catch {
    return false
  }
}

function plainWithPort(v: string): boolean {
  const m = /^(.+):(\d{1,5})$/.exec(v)
  if (!m || +m[2] < 1 || +m[2] > 65535) return false
  return m[1].includes(':') ? /^\[.+\]$/.test(m[1]) && ipAddress(m[1]) : ipAddress(m[1])
}
