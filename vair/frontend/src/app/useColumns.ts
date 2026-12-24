import { useMemo, useState } from 'react'
import type { PointerEvent as RPointerEvent } from 'react'
import { COL_MAX_CH, COL_MIN_CH, hiddenColumns, loadColWidths, orderColumns, saveColWidths, type ColWidths } from '../tablecols'
import { useColumnFit, type FitInput } from './columnfit'

const NO_WIDTHS: Record<string, number> = {}

// Cols is what a row needs to know: which columns are on screen, and each one's
// place. A cell takes its place through CSS order: the grid lays the cells out
// in that order against tracks written in the same order (--cols), and the
// row's markup stays one list.
export type Cols = { shown: string[]; at: Record<string, { order: number }> }

export type Columns = ReturnType<typeof useColumns>

// The tab's own columns (tablecols.ts): which it shows and in what order — the
// tab's settings — and the widths dragged by hand, this window's own.
export function useColumns(
  tabColumns: Record<string, any> | undefined, // the setting, by tab
  applySettings: (patch: Record<string, any>) => void,
  fit: Omit<FitInput, 'order' | 'hidden' | 'handCh'>,
) {
  const tab = fit.tab
  const own = tabColumns?.[tab]
  const { order, hidden, cols } = useMemo(() => {
    const order = orderColumns(own?.order)
    const hidden = hiddenColumns(own?.hidden)
    const shown = order.filter((c) => !hidden.has(c))
    const cols: Cols = { shown, at: {} }
    shown.forEach((c, i) => {
      cols.at[c] = { order: i }
    })
    return { order, hidden, cols }
  }, [own])
  const [colW, setColW] = useState<ColWidths>(loadColWidths)
  const { refit, holdName, releaseName } = useColumnFit({ ...fit, order, hidden, handCh: colW[tab] || NO_WIDTHS })

  const setTabColumns = (order: string[], hidden: string[]) =>
    applySettings({ table_columns: { ...(tabColumns || {}), [tab]: { hidden, order } } })
  // The widths back to automatic; which columns are shown and their order
  // stay as they are — those are choices of their own, made one at a time.
  const resetTabColumns = () => {
    refit()
    setColW((prev) => {
      const n = { ...prev }
      delete n[tab]
      saveColWidths(n)
      return n
    })
  }
  const clearColWidth = (target: string) =>
    setColW((prev) => {
      const t = { ...(prev[tab] || {}) }
      delete t[target]
      const n = { ...prev, [tab]: t }
      saveColWidths(n)
      return n
    })
  // Dragging the border between two headings sets the width of the column on
  // its left, and only that: the border follows the pointer and the columns to
  // its right move with it. NAME's share of the window is held where it is for
  // the drag — the row may then run past the window and scroll, or leave room
  // at its right end — and dragging NAME's own border sets NAME.
  const startColResize = (e: RPointerEvent, target: string) => {
    if (e.button !== 0) return
    e.preventDefault()
    e.stopPropagation()
    const th = document.querySelector('.thw .gh.' + target) as HTMLElement | null
    if (!th) return
    const probe = document.getElementById('ch-probe')
    const ch = (probe && probe.getBoundingClientRect().width / 10) || 7
    const start = th.getBoundingClientRect().width
    holdName(target === 'cn')
    const x0 = e.clientX
    const handle = e.currentTarget as HTMLElement
    handle.classList.add('on')
    document.body.classList.add('col-resizing')
    const move = (ev: PointerEvent) => {
      const w = Math.min(COL_MAX_CH, Math.max(COL_MIN_CH, Math.round(((start + ev.clientX - x0) / ch) * 2) / 2))
      setColW((prev) => (prev[tab]?.[target] === w ? prev : { ...prev, [tab]: { ...(prev[tab] || {}), [target]: w } }))
    }
    const up = () => {
      handle.classList.remove('on')
      document.body.classList.remove('col-resizing')
      window.removeEventListener('pointermove', move)
      window.removeEventListener('pointerup', up)
      window.removeEventListener('pointercancel', up)
      releaseName()
      setColW((prev) => {
        saveColWidths(prev)
        return prev
      })
    }
    window.addEventListener('pointermove', move)
    window.addEventListener('pointerup', up)
    window.addEventListener('pointercancel', up)
  }
  return { order, hidden, cols, setTabColumns, resetTabColumns, clearColWidth, startColResize, refit }
}
