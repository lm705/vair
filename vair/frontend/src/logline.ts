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
