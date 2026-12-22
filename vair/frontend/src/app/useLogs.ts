import { useEffect, useRef, useState } from 'react'
import { LogService } from '../../bindings/vair/internal/services'
import { copyText } from '../clipboard'
import { fmtLogTime, isImp } from '../logline'
import { REMOTE_RESYNC } from '../remote'
import { useEvent, useWailsEvent } from './useEvent'

const MAX_LINES = 2000
const MAX_IMPORTANT = 500

export type Logs = ReturnType<typeof useLogs>

// The lines of the log panel and its filters. They are kept while the panel is
// closed; the lines are read again when it opens, and followed while it is open.
export function useLogs(open: boolean) {
  const [lines, setLines] = useState<any[]>([])
  // Second, much smaller buffer holding ONLY the important lines (mirrors the
  // backend's own important ring). The main buffer is capped, so a verbose
  // engine flood pushes an error out of it within seconds; this one only ever
  // receives important lines, so the error is still there minutes later.
  const [impLines, setImpLines] = useState<any[]>([])
  const [find, setFind] = useState('') // free-text search
  const [src, setSrc] = useState('')
  const [lvl, setLvl] = useState('')
  const [auto, setAuto] = useState(true)
  // Auto-scroll off means "hold still". The panel used to keep taking lines
  // while the user was reading one: the ring trims from the top, every row
  // shifts up, and the line being read walks off the screen — the whole reason
  // to switch auto-scroll off in the first place. Held lines wait here and go
  // in when the reader asks for them.
  const held = useRef<any[]>([])
  const [heldN, setHeldN] = useState(0)
  const [copied, setCopied] = useState(false)
  // A monotonic id per line, so React can tell the rows apart. With an index
  // for a key every row's text changes when the window scrolls, and the whole
  // list is rewritten several times a second under a flood.
  const seq = useRef(0)
  const tag = (ls: any[]) => ls.map((l) => ({ ...l, _id: seq.current++ }))

  const append = (batch: any[]) => {
    setLines((prev) => [...prev, ...batch].slice(-MAX_LINES))
    const imp = batch.filter(isImp)
    if (imp.length) setImpLines((prev) => [...prev, ...imp].slice(-MAX_IMPORTANT))
  }
  const dropHeld = () => {
    held.current = []
    setHeldN(0)
  }
  const load = useEvent(() => {
    LogService.Get().then((ls) => setLines(tag(ls ?? [])))
    LogService.GetImportant().then((ls) => setImpLines(tag(ls ?? [])))
  })
  useEffect(() => {
    if (!open) return
    dropHeld()
    load()
  }, [open, load])
  useWailsEvent(REMOTE_RESYNC, () => {
    if (open) load()
  })
  useWailsEvent('log', (e: any) => {
    const raw = e?.data?.payload
    if (!open || !Array.isArray(raw)) return
    const batch = tag(raw)
    if (auto) {
      append(batch)
      return
    }
    // Held, not dropped: the same cap as the panel, so a long read cannot grow
    // this without bound either.
    held.current = [...held.current, ...batch].slice(-MAX_LINES)
    setHeldN(held.current.length)
  })
  // releaseHeld puts the lines that arrived while the view was held into the
  // panel — on demand, or when auto-scroll comes back on.
  const releaseHeld = () => {
    const batch = held.current
    dropHeld()
    if (batch.length) append(batch)
  }
  const setAutoScroll = (on: boolean) => {
    setAuto(on)
    if (on) releaseHeld()
  }
  const pass = (l: any): boolean => {
    if (src && l.src !== src) return false
    if (find && !(l.msg || '').toLowerCase().includes(find.toLowerCase())) return false
    if (!lvl) return true // "all"
    // "important" = everything that is NOT an engine [Info] line. That keeps the
    // warnings and errors, Vair's own messages (connect, refresh, AUTO) AND the
    // engines' access lines ("… accepted … [http -> proxy]"), which say which
    // destination was requested and which outbound took it — the genuinely
    // useful part. Only xray/sing-box's [Info] narration is dropped.
    if (lvl === 'important') return isImp(l)
    // Untagged engine lines ("… accepted … [http -> proxy]") rank BELOW info:
    // they used to share info's rank, which made "info+" identical to "all".
    const rank: any = { raw: 0, info: 1, warn: 2, error: 3 }
    const need: any = { info: 1, warn: 2, error: 3 }
    return (rank[l.lvl] ?? 0) >= (need[lvl] ?? 0)
  }
  // In "important" mode the panel reads the dedicated buffer instead of the
  // main one, so the lines survive an engine flood. Every other mode filters
  // the main buffer as before.
  const base = lvl === 'important' ? impLines : lines
  const shown = base.filter(pass)
  // Copies what the panel shows, with its filters. Through the shared helper:
  // the async clipboard API is often refused in the webview, and the copy used
  // to fail without a word.
  const copy = () => {
    copyText(shown.map((l) => fmtLogTime(l.t) + ' ' + (l.src || '') + ' ' + l.msg).join('\n'))
    setCopied(true)
    window.setTimeout(() => setCopied(false), 1200)
  }
  // Clear empties the panel and the store behind it — and the lines held back
  // while auto-scroll was off, which otherwise came back with the next click.
  const clear = () => {
    LogService.Clear()
    setLines([])
    setImpLines([])
    dropHeld()
  }
  return {
    lines, impLines, base, shown, find, setFind, src, setSrc, lvl, setLvl, auto, setAutoScroll,
    heldN, releaseHeld, copied, copy, clear,
  }
}
