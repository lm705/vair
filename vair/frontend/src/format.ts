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

// fmtDur is a duration in its two largest units: "1h 5m", "5m 3s", "12s". With
// tt its units are in the language of a dialog: «5 мин 3 с».
export function fmtDur(sec: number, tt?: (s: string) => string): string {
  const part = (n: number, unit: string) => (tt && tt(unit) !== unit ? n + ' ' + tt(unit) : n + unit)
  const s = Math.max(0, Math.floor(sec || 0))
  const h = Math.floor(s / 3600)
  const m = Math.floor((s % 3600) / 60)
  if (h > 0) return part(h, 'h') + ' ' + part(m, 'm')
  return m > 0 ? part(m, 'm') + ' ' + part(s % 60, 's') : part(s, 's')
}

// fmtUptime is how long the connection has been up; nothing before it has.
export const fmtUptime = (s: number) => (s > 0 ? fmtDur(s) : '')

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
