// Numbers, durations and errors as the interface writes them.

export function fmtBytes(n: number): string {
  if (!n || n < 0) return '0 B'
  if (n < 1024) return n + ' B'
  const units = ['KB', 'MB', 'GB', 'TB']
  let v = n / 1024
  let i = 0
  while (v >= 1024 && i < units.length - 1) {
    v /= 1024
    i++
  }
  const s = v >= 100 ? v.toFixed(0) : v >= 10 ? v.toFixed(1) : v.toFixed(2)
  return s + ' ' + units[i]
}

export function fmtUptime(s: number): string {
  if (!s || s < 0) return ''
  const h = Math.floor(s / 3600)
  const m = Math.floor((s % 3600) / 60)
  const ss = s % 60
  return h > 0 ? h + 'h ' + m + 'm' : m > 0 ? m + 'm ' + ss + 's' : ss + 's'
}

// A speed reading in at most ten characters: two decimals under 100 MB/s,
// one above it, none above a thousand. The speed chip is sized to the longest
// of these, so the cap is what keeps the column from growing for a number
// nobody has.
export function fmtSpeed(v: number) {
  const d = v >= 1000 ? 0 : v >= 100 ? 1 : 2
  return v.toFixed(d) + ' MB/s'
}

// stabTitle is the same history in words, for the hover.
export function stabTitle(tt: (s: string) => string, st: any): string {
  const parts = [
    `${tt('Checks')}: ${st.samples}`,
    `${tt('Average')}: ${st.avg} ms`,
    `${tt('Jitter')}: ±${st.jitter} ms`,
  ]
  if (st.percent >= 0) parts.push(`${tt('Answered')}: ${st.percent}%`)
  else parts.push(tt('Too few checks to judge'))
  return parts.join('\n')
}

// shortReason is the last part of an error — "…: EOF" says EOF — as a test's
// chip shows it; the whole message goes in the title.
export function shortReason(s?: string): string {
  if (!s) return ''
  const i = s.lastIndexOf(': ')
  const tail = i >= 0 && i < s.length - 2 ? s.slice(i + 2) : s
  return /deadline|timeout/i.test(s) && tail.length > 24 ? 'timeout' : tail
}

export function protoLabel(pr: string): string {
  if (pr === 'hysteria2') return 'hy2'
  if (pr === 'hysteria') return 'hy1'
  if (pr === 'wireguard') return 'wg'
  return pr
}
