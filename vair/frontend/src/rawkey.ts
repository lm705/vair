function rawBody(raw: string): string {
  const i = (raw || '').lastIndexOf('#')
  return i >= 0 ? raw.slice(0, i) : raw || ''
}

// rawKey is what "the same configuration" means when two rows are compared.
//
// The name is already out of it (rawBody drops the #fragment), which is why a
// server renamed by its subscription still lights up. What was left in was the
// spelling of the query: the same configuration pasted twice can arrive as
// `path=%2F` and as `path=/`, or with its parameters in another order, and the
// row on the second tab then stayed unlit while the first one was connected.
//
// Percent-decoded and sorted, both spellings are one key. Nothing else is
// touched — no lowercasing, because a UUID is case-insensitive but a
// Shadowsocks key is not.
export function rawKey(raw: string): string {
  const body = rawBody(raw)
  const q = body.indexOf('?')
  const dec = (v: string) => {
    try {
      return decodeURIComponent(v)
    } catch {
      return v // a stray % is not ours to fix — compare it as written
    }
  }
  if (q < 0) return dec(body)
  const head = dec(body.slice(0, q))
  const params = body
    .slice(q + 1)
    .split('&')
    .filter(Boolean)
    .map((p) => {
      const e = p.indexOf('=')
      return e < 0 ? dec(p) : dec(p.slice(0, e)) + '=' + dec(p.slice(e + 1))
    })
    .sort()
  return head + '?' + params.join('&')
}
