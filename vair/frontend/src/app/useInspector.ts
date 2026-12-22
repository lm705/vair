import { useEffect, useRef, useState } from 'react'
import type { PointerEvent as RPointerEvent } from 'react'
import type { InspTab } from '../Inspector'

// The inspector at the right of the table: which tab it shows, or null while it
// is closed. Closed at every start — it is opened when wanted, not kept open
// (the window is the list of servers first). The last tab and the width are
// remembered for the next time it opens.
export function useInspector() {
  const [inspTab, setInspTab] = useState<InspTab | null>(null)
  const [inspW, setInspW] = useState<number>(() => {
    try {
      const v = Number(localStorage.getItem('vair.insp.w'))
      return v >= 280 && v <= 720 ? v : 360
    } catch {
      return 360
    }
  })
  // openInspector shows a tab of the inspector; asked for the tab it already
  // shows, it closes — so the ▾ beside AUTO or DPI, and the session "i", work as
  // a switch for their own tab.
  const lastInspTab = useRef<InspTab | null>(null)
  if (lastInspTab.current === null) {
    lastInspTab.current = 'session'
    try {
      const t = localStorage.getItem('vair.insp.tab')
      if (t === 'session' || t === 'auto' || t === 'dpi') lastInspTab.current = t
    } catch {
      /* storage unavailable: the default tab */
    }
  }
  const openInspector = (tab: InspTab) =>
    setInspTab((cur) => {
      if (cur === tab) return null
      lastInspTab.current = tab
      try {
        localStorage.setItem('vair.insp.tab', tab)
      } catch {
        /* not remembered, nothing else lost */
      }
      return tab
    })
  const toggleInspector = () => setInspTab((cur) => (cur ? null : lastInspTab.current || 'session'))
  // The table fits its columns to the width it has; the inspector takes some of
  // it without the window changing size, so the table is told to look again.
  useEffect(() => {
    window.dispatchEvent(new Event('resize'))
  }, [inspTab !== null, inspW])
  // The edge between the table and the inspector moves it, within bounds that
  // leave the table usable.
  const startInspDrag = (e: RPointerEvent<HTMLDivElement>) => {
    e.preventDefault()
    const el = e.currentTarget
    el.setPointerCapture(e.pointerId)
    const right = (el.parentElement?.getBoundingClientRect().right ?? window.innerWidth)
    let w = inspW
    const move = (ev: PointerEvent) => {
      const max = Math.max(300, Math.min(720, Math.round(window.innerWidth * 0.6)))
      w = Math.max(280, Math.min(max, Math.round(right - ev.clientX)))
      setInspW(w)
    }
    const up = () => {
      el.removeEventListener('pointermove', move)
      el.removeEventListener('pointerup', up)
      el.removeEventListener('pointercancel', up)
      try {
        localStorage.setItem('vair.insp.w', String(w))
      } catch {
        /* the width is not remembered */
      }
    }
    el.addEventListener('pointermove', move)
    el.addEventListener('pointerup', up)
    el.addEventListener('pointercancel', up)
  }
  return { inspTab, inspW, openInspector, toggleInspector, closeInspector: () => setInspTab(null), startInspDrag }
}
