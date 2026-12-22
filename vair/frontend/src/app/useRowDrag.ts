import { useState } from 'react'
import type { PointerEvent as RPointerEvent, RefObject } from 'react'
import type { HeldRow, RowStore } from './rowstore'
import type { Selection } from './useSelection'
import { useEvent } from './useEvent'

export type DropAt = { idx: number; after: boolean } | null

// Moving rows by hand. Dragging starts on the row's grip and only after the
// pointer has travelled a few pixels, so a click on the grip stays a click. The
// rows on screen are read for where the pointer is — the list is virtual, so
// there is no other record of them — and near the top or bottom edge the list
// scrolls on its own. Esc puts everything back.
export function useRowDrag(
  box: RefObject<HTMLDivElement | null>,
  store: RowStore,
  sel: Selection,
  commit: (idxs: number[], target: number, after: boolean) => void,
) {
  // The rows being dragged, and where they would land: before or after the row
  // with this index.
  const [moving, setMoving] = useState<Set<number> | null>(null)
  const [dropAt, setDropAt] = useState<DropAt>(null)

  const start = useEvent((e: RPointerEvent, r: HeldRow) => {
    if (e.button !== 0) return
    const tw = box.current
    if (!tw) return
    e.preventDefault()
    e.stopPropagation()
    sel.onlyIfOut(r)
    const idxs = sel.now.current.has(r.index) ? [...sel.now.current].sort((x, y) => x - y) : [r.index]
    const held = new Set(idxs)
    // Starred rows stay at the top in every order, the tab's own included, so a
    // row dropped among the other kind would not show where it was put. The
    // line keeps to the dragged rows' own group; a mixed selection goes
    // anywhere.
    const favs = idxs.map((i) => !!store.find(i)?.fav)
    const group = favs.every(Boolean) ? '1' : favs.some(Boolean) ? '' : '0'
    const startY = e.clientY
    let lastY = e.clientY
    let started = false
    let target: { idx: number; after: boolean } | null = null
    let raf = 0
    const pick = () => {
      const rows = (Array.from(tw.querySelectorAll('.gtable .grow[data-idx]')) as HTMLElement[]).filter(
        (el) => !group || el.dataset.fav === group,
      )
      if (!rows.length) return
      let t: { idx: number; after: boolean } | null = null
      const first = rows[0].getBoundingClientRect()
      const last = rows[rows.length - 1].getBoundingClientRect()
      if (lastY < first.top) t = { idx: Number(rows[0].dataset.idx), after: false }
      else if (lastY >= last.bottom) t = { idx: Number(rows[rows.length - 1].dataset.idx), after: true }
      else
        for (const el of rows) {
          const b = el.getBoundingClientRect()
          if (lastY >= b.top && lastY < b.bottom) {
            t = { idx: Number(el.dataset.idx), after: lastY >= b.top + b.height / 2 }
            break
          }
        }
      if (t && held.has(t.idx)) t = null
      if (t?.idx !== target?.idx || t?.after !== target?.after) {
        target = t
        setDropAt(t)
      }
    }
    const tick = () => {
      raf = 0
      const b = tw.getBoundingClientRect()
      const edge = 36
      let dy = 0
      if (lastY < b.top + edge) dy = -Math.ceil((b.top + edge - lastY) / 3)
      else if (lastY > b.bottom - edge) dy = Math.ceil((lastY - (b.bottom - edge)) / 3)
      if (!dy) return
      tw.scrollTop += dy
      pick()
      raf = requestAnimationFrame(tick)
    }
    const move = (ev: PointerEvent) => {
      lastY = ev.clientY
      if (!started) {
        if (Math.abs(ev.clientY - startY) < 4) return
        started = true
        setMoving(held)
        document.body.classList.add('row-dragging')
      }
      pick()
      if (!raf) raf = requestAnimationFrame(tick)
    }
    const finish = (done: boolean) => {
      window.removeEventListener('pointermove', move)
      window.removeEventListener('pointerup', up)
      window.removeEventListener('pointercancel', cancel)
      window.removeEventListener('keydown', key, true)
      if (raf) cancelAnimationFrame(raf)
      document.body.classList.remove('row-dragging')
      setMoving(null)
      setDropAt(null)
      if (done && started && target) commit(idxs, target.idx, target.after)
    }
    const up = () => finish(true)
    const cancel = () => finish(false)
    const key = (ev: KeyboardEvent) => {
      if (ev.key !== 'Escape') return
      ev.preventDefault()
      ev.stopPropagation()
      finish(false)
    }
    window.addEventListener('pointermove', move)
    window.addEventListener('pointerup', up)
    window.addEventListener('pointercancel', cancel)
    window.addEventListener('keydown', key, true)
  })
  return { moving, dropAt, start }
}
