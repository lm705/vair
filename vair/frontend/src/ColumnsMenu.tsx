// ColumnsMenu is the main table's column menu, opened by the ▥ button at the
// end of the heading row (and only there: a right click on a heading clears the
// sort, as it always has). It shows the active tab's columns in their order:
// a check to show or hide each one — NAME and ACTIONS stay — a grip to drag
// one to another place, and a reset that brings back every column, the
// default order and the automatic widths.
import { useEffect, useRef, useState } from 'react'
import type { PointerEvent as RPointerEvent } from 'react'
import { COL_LABEL, COL_LOCKED } from './tablecols'

export default function ColumnsMenu({
  at,
  order,
  hidden,
  tt,
  onChange,
  onReset,
  onClose,
}: {
  // Where the menu hangs: its right edge and its top, in window coordinates.
  at: { right: number; top: number }
  order: string[]
  hidden: Set<string>
  tt: (en: string) => string
  onChange: (order: string[], hidden: string[]) => void
  onReset: () => void
  onClose: () => void
}) {
  const box = useRef<HTMLDivElement>(null)
  // The column being dragged, and the place among the movable ones it would
  // land at (0 = before the first, n = after the last).
  const [drag, setDrag] = useState<{ id: string; over: number } | null>(null)
  const closeRef = useRef(onClose)
  closeRef.current = onClose

  useEffect(() => {
    // A press anywhere else closes it — but not one on the Columns button
    // (app/TableHead.tsx), which closes it with its own click: closed here first, the
    // click that followed opened it again.
    const down = (e: MouseEvent) => {
      const t = e.target as Element
      if (t instanceof Element && t.closest('.col-btn')) return
      if (box.current && !box.current.contains(t)) closeRef.current()
    }
    const key = (e: KeyboardEvent) => {
      if (e.key === 'Escape') {
        e.stopPropagation()
        closeRef.current()
      }
    }
    const resized = () => closeRef.current()
    document.addEventListener('mousedown', down, true)
    window.addEventListener('keydown', key, true)
    window.addEventListener('resize', resized)
    return () => {
      document.removeEventListener('mousedown', down, true)
      window.removeEventListener('keydown', key, true)
      window.removeEventListener('resize', resized)
    }
  }, [])

  // ACTIONS ends every row and is not moved.
  const movable = order.filter((id) => id !== 'ca')
  const hiddenList = (h: Set<string>) => order.filter((id) => h.has(id))

  const toggle = (id: string) => {
    if (COL_LOCKED.has(id)) return
    const h = new Set(hidden)
    if (h.has(id)) h.delete(id)
    else h.add(id)
    onChange(order, hiddenList(h))
  }

  const startDrag = (e: RPointerEvent, id: string) => {
    e.preventDefault()
    const rows = Array.from(box.current?.querySelectorAll<HTMLElement>('.colm-row[data-move="1"]') || [])
    const place = (y: number) => {
      let i = 0
      for (; i < rows.length; i++) {
        const r = rows[i].getBoundingClientRect()
        if (y < r.top + r.height / 2) break
      }
      return i
    }
    let over = movable.indexOf(id)
    setDrag({ id, over })
    document.body.classList.add('row-dragging')
    const move = (ev: PointerEvent) => {
      over = place(ev.clientY)
      setDrag({ id, over })
    }
    const up = () => {
      window.removeEventListener('pointermove', move)
      window.removeEventListener('pointerup', up)
      window.removeEventListener('pointercancel', up)
      document.body.classList.remove('row-dragging')
      setDrag(null)
      const from = movable.indexOf(id)
      const next = movable.filter((c) => c !== id)
      const to = over > from ? over - 1 : over
      next.splice(Math.max(0, Math.min(next.length, to)), 0, id)
      if (next.join() !== movable.join()) onChange([...next, 'ca'], hiddenList(hidden))
    }
    window.addEventListener('pointermove', move)
    window.addEventListener('pointerup', up)
    window.addEventListener('pointercancel', up)
  }

  return (
    <div
      className="colm"
      ref={box}
      role="menu"
      aria-label={tt('Columns')}
      style={{ right: Math.max(4, window.innerWidth - at.right), top: at.top }}
    >
      <div className="colm-ttl">{tt('Columns')}</div>
      {order.map((id) => {
        const locked = COL_LOCKED.has(id)
        const shown = !hidden.has(id)
        const m = movable.indexOf(id)
        const cls =
          'colm-row' +
          (drag?.id === id ? ' dragging' : '') +
          (drag && m >= 0 && drag.over === m ? ' drop-before' : '') +
          (drag && m === movable.length - 1 && drag.over === movable.length ? ' drop-after' : '')
        return (
          <div key={id} className={cls} data-move={id === 'ca' ? '0' : '1'} role="menuitemcheckbox" aria-checked={shown}>
            <label className={'colm-check' + (locked ? ' locked' : '')}>
              <input type="checkbox" checked={shown} disabled={locked} onChange={() => toggle(id)} />
              <span className="colm-name">{COL_LABEL[id]}</span>
              {locked && <span className="colm-note">{tt('always shown')}</span>}
            </label>
            {id !== 'ca' && (
              <span className="colm-grip" title={tt('Drag to change the order')} onPointerDown={(e) => startDrag(e, id)}>
                ⋮⋮
              </span>
            )}
          </div>
        )
      })}
      <div className="colm-sep" />
      <button type="button" className="colm-reset" onClick={onReset}>
        {tt('Reset the widths')}
      </button>
      <div className="colm-hint">{tt('Drag a border between two headings to change a width; double-click it to give the column its automatic width back.')}</div>
    </div>
  )
}
