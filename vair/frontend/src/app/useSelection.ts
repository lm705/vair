import { useMemo, useRef, useState } from 'react'
import type { MouseEvent } from 'react'
import { ConfigService } from '../../bindings/vair/internal/services'
import type { HeldRow, RowStore } from './rowstore'
import type { View } from './types'
import { useEvent } from './useEvent'

export type Selection = ReturnType<typeof useSelection>

// The rows that are selected. Rows are named by their index in the tab, and an
// index is a position: a refresh of the tab's source numbers the rows again. So
// the configuration of every selected row is held beside its index — it goes
// with the index to the backend, and finds the row again after a reload.
export function useSelection(store: RowStore, view: View, activeTab: () => string) {
  const [selected, setSelected] = useState<Set<number>>(new Set())
  const now = useRef(selected)
  now.current = selected
  const raws = useRef(new Map<number, string>())
  const anchor = useRef<number | null>(null) // where a Shift+click range starts

  const clear = useEvent(() => {
    setSelected(new Set())
    raws.current.clear()
  })
  // only selects one row and nothing else.
  const only = useEvent((r: HeldRow) => {
    raws.current.clear()
    raws.current.set(r.index, r.raw)
    setSelected(new Set([r.index]))
  })
  // onlyIfOut is for a menu or a drag opened on a row: inside the selection it
  // acts on all of it, outside on that row.
  const onlyIfOut = useEvent((r: HeldRow) => {
    if (!now.current.has(r.index)) only(r)
  })
  const add = useEvent((r: HeldRow) => {
    setSelected((prev) => new Set(prev).add(r.index))
    raws.current.set(r.index, r.raw)
  })
  const toggle = useEvent((r: HeldRow) => {
    setSelected((prev) => {
      const n = new Set(prev)
      if (n.has(r.index)) {
        n.delete(r.index)
        raws.current.delete(r.index)
      } else {
        n.add(r.index)
        raws.current.set(r.index, r.raw)
      }
      return n
    })
    anchor.current = r.index
  })

  // An index names a configuration only while the view and the numbering of its
  // tab stay as they are. stillSo() asked before a call says afterwards whether
  // its answer still means these rows: one that came after a switch of tab used
  // to select rows of the new tab by the numbers of the old one.
  const numbering = useRef(0)
  const stillSo = () => {
    const seq = store.seq
    const n = numbering.current
    return () => seq === store.seq && n === numbering.current
  }
  // withOrder runs cb with every index of the view in order — not only of the
  // rows that are here.
  const withOrder = (cb: (idxList: number[]) => void) => {
    if (store.order) {
      cb(store.order)
      return
    }
    const still = stillSo()
    const gen = store.gen
    ConfigService.Indices(view.tab, view.sort, view.filter, view.protos)
      .then((idx) => {
        if (!still()) return
        const list = idx ?? []
        // Sorted anew meanwhile: right for this click, not worth keeping.
        if (gen === store.gen) store.setOrder(list)
        cb(list)
      })
      .catch(() => {
        if (still()) cb([])
      })
  }
  const click = useEvent((idx: number, e: MouseEvent) => {
    const r = store.find(idx)
    if (e.shiftKey && anchor.current !== null && now.current.size > 0) {
      // Range select over the FULL ordered set (1.10 semantics): a span
      // crossing windows the client never loaded still selects every row in
      // between; their raws are fetched so copy is complete.
      const start = anchor.current
      withOrder((idxList) => {
        const from = idxList.indexOf(start)
        const to = idxList.indexOf(idx)
        if (from < 0 || to < 0) {
          setSelected((prev) => {
            const n = new Set(prev)
            n.add(idx)
            if (r) raws.current.set(idx, r.raw)
            return n
          })
          return
        }
        const lo = Math.min(from, to)
        const hi = Math.max(from, to)
        const range = idxList.slice(lo, hi + 1)
        setSelected((prev) => {
          const n = new Set(prev)
          for (const ix of range) n.add(ix)
          return n
        })
        // Pull raws for copy in the background (only the ones we don't hold).
        const need = range.filter((ix) => !raws.current.has(ix))
        const still = stillSo()
        if (need.length)
          ConfigService.RawsFor(view.tab, need).then((got) => {
            if (!still()) return
            got?.forEach((raw, i) => {
              if (raw) raws.current.set(need[i], raw)
            })
          })
      })
      anchor.current = idx
      return
    }
    setSelected((prev) => {
      const n = new Set(prev)
      if (e.ctrlKey || e.metaKey) {
        if (n.has(idx)) {
          n.delete(idx)
          raws.current.delete(idx)
        } else {
          n.add(idx)
          if (r) raws.current.set(idx, r.raw)
        }
      } else {
        if (n.has(idx) && n.size === 1) {
          n.clear()
          raws.current.clear()
        } else {
          n.clear()
          raws.current.clear()
          n.add(idx)
          if (r) raws.current.set(idx, r.raw)
        }
      }
      anchor.current = idx
      return n
    })
  })

  // all selects every row of the view — not only the ones that are here — with
  // the configurations, for the copy.
  const all = useEvent(() => {
    const still = stillSo()
    ConfigService.RawsAll(view.tab, view.sort, view.filter, view.protos).then((d: any) => {
      if (!still()) return
      const idx: number[] = d?.idx ?? []
      const raw: string[] = d?.raw ?? []
      raws.current.clear()
      idx.forEach((ix, i) => {
        if (raw[i]) raws.current.set(ix, raw[i])
      })
      setSelected(new Set(idx))
    })
  })

  // followReload runs when the active tab's rows were loaded again. A refresh of
  // its source numbers them from the top, and every index held from before names
  // another configuration: the selection moved to the row that took the selected
  // one's place, and Delete removed that one. The selection follows its
  // configurations to where they are now, dropping the ones that are gone.
  const followReload = useEvent(() => {
    numbering.current++
    if (now.current.size === 0) return
    const still = stillSo()
    const tab = activeTab()
    const held = [...now.current].map((i) => [i, raws.current.get(i) || ''] as const).filter(([, r]) => r)
    const anchorRaw = raws.current.get(anchor.current ?? -1) || ''
    ConfigService.IndicesOf(
      tab,
      held.map(([, r]) => r),
    ).then((now) => {
      if (tab !== activeTab() || !still()) return
      const next = new Set<number>()
      raws.current.clear()
      now?.forEach((ni, k) => {
        if (ni < 0) return
        next.add(ni)
        raws.current.set(ni, held[k][1])
        if (held[k][1] === anchorRaw) anchor.current = ni
      })
      setSelected(next)
    })
  })

  // rawOf is the configuration of a selected row, or of any row that is here.
  const rawOf = useEvent((i: number) => raws.current.get(i) || store.find(i)?.raw || '')
  // The selection, or the one row a menu was opened on.
  const or = useEvent((idx?: number) =>
    now.current.size > 0 ? [...now.current] : idx !== undefined ? [idx] : [],
  )
  // inViewOrder is the selection as it stands on screen, so what is copied
  // matches what the user sees.
  const inViewOrder = useEvent(() => {
    const pos = store.place
    const idxs = [...now.current]
    if (pos) idxs.sort((a, b) => (pos.get(a) ?? 0) - (pos.get(b) ?? 0))
    return { idxs, raws: idxs.map((i) => raws.current.get(i)).filter(Boolean) as string[] }
  })

  // move puts rows elsewhere in the tab, and the selection follows them. The
  // rows keep their order among themselves; the backend answers with their new
  // indices, which ascend in tab order, so the k-th old one is the k-th new one.
  const move = useEvent((idxs: number[], target: number, after: boolean, done: () => void) => {
    const tab = activeTab()
    const held = idxs.map((i) => raws.current.get(i))
    ConfigService.MoveEntries(tab, idxs, target, after).then((res: number[] | null) => {
      if (!res || !res.length || tab !== activeTab()) return
      numbering.current++
      raws.current.clear()
      res.forEach((ni, k) => {
        const raw = held[k]
        if (raw) raws.current.set(ni, raw)
      })
      setSelected(new Set(res))
      done()
    })
  })
  // The same object until the selection changes: the table is behind memo.
  return useMemo(
    () => ({
      selected, now, anchor, clear, only, onlyIfOut, add, toggle, click, all, followReload, rawOf, or, inViewOrder, move,
    }),
    // eslint-disable-next-line react-hooks/exhaustive-deps
    [selected],
  )
}
