export function fmtLogTime(ms: number): string {
  const d = new Date(ms)
  const p = (n: number) => (n < 10 ? '0' + n : '' + n)
  return p(d.getHours()) + ':' + p(d.getMinutes()) + ':' + p(d.getSeconds())
}

// isImp mirrors core.isImportant — everything except the engines' [Info]
// narration. Both sides must agree, or the live stream and the buffer fetched
// on open would disagree about what belongs in the "important" view.
export function isImp(l: any): boolean {
  return l.lvl !== 'info' || l.src === 'vair' || l.src === 'test'
}

// A window gets the program's log in two ways: the buffer it asks for, and the
// new lines sent several times a second, some of which are in the buffer too.
// The lines are numbered (core/logging.go), and joinLog adds to `have` only
// those of `more` that come after it: each is shown once, whichever came first.
export function joinLog<L extends { n?: number }>(have: L[], more: L[], max: number): L[] {
  const last = have.length ? (have[have.length - 1].n ?? 0) : 0
  const fresh = more.filter((l) => !((l.n ?? Infinity) <= last))
  return fresh.length ? [...have, ...fresh].slice(-max) : have
}
