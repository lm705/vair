import { memo, useEffect, useLayoutEffect, useRef, useState, useSyncExternalStore } from 'react'
import type { Dispatch, KeyboardEvent, SetStateAction } from 'react'
import { useVirtualizer } from '@tanstack/react-virtual'
import { ConfigService, TestService } from '../../bindings/vair/internal/services'
import { copyText } from '../clipboard'
import ColumnsMenu from '../ColumnsMenu'
import { openMenuFromKeyboard } from '../FloatingMenu'
import { useCoarsePointer } from '../pointer'
import ConfigRow, { type Grip, type RowActions } from './ConfigRow'
import { crossfadeOK } from './crossfade'
import { WINDOW, type HeldRow, type RowStore } from './rowstore'
import TableHead from './TableHead'
import TableMessage, { hasMessage } from './TableMessage'
import type { Menu, Sort, TT, View } from './types'
import { useColumns } from './useColumns'
import { useEvent, useWailsEvent } from './useEvent'
import { useLongPress } from './useLongPress'
import { useRowDrag } from './useRowDrag'
import type { Selection } from './useSelection'

const ROW_H = 33 // measured 1.10 row: act-cell button 22px + td padding 10 + border 1
// On a touch screen the row buttons are 32px rather than 22 (style.css), and the
// row grows by the difference.
const ROW_TOUCH_EXTRA = 10

// The part of the connection the table shows: which rows are in the session.
// An object of its own, so that the rest of what a connection reports — its
// traffic, its checks — does not draw the table again.
export type Lit = {
  status?: string
  mode?: string
  connRaw?: string
  connKey?: string
  chainRaws: string[]
  chainKeys: string[]
  outdated?: boolean // a reconnect would apply what has changed in the settings
}

type Props = {
  store: RowStore
  view: View
  reloadKey: number
  total: number
  tabTotal: number
  stats: () => any // the header's figures now, to put aside with a tab that is left
  setTotal: (n: number) => void
  setStats: (s: any) => void
  onResult: () => void // a test's result landed on a row
  runTest: (started: Promise<void>) => void
  reload: () => void
  setSort: (s: Sort) => void
  clearFilter: () => void
  sel: Selection
  lit: Lit
  lastKey: string
  exitKey: string
  mode: 'proxy' | 'tun'
  onConnect: (idx: number, raw: string) => void
  onReconnect: () => void
  loading: { op?: string } | null
  actTab: any
  srcErr: string | undefined
  sourcesOff: boolean
  tabColumns: Record<string, any> | undefined
  fontSize: number | undefined
  applySettings: (patch: Record<string, any>) => void
  lang: string
  tt: TT
  renaming: { idx: number; raw: string } | null
  copied: Set<number>
  flashCopied: (idxs: number[]) => void
  setRenaming: (r: null) => void
  setMenu: Dispatch<SetStateAction<Menu | null>>
  onHistory: (idx: number, raw: string) => void
  onMove: (idxs: number[], target: number, after: boolean) => void
  onTabSettings: () => void
  onAddConfig: () => void
  onPaste: () => void
}

// The list of configurations. The rows live in a RowStore and are fetched in
// windows as they are scrolled to; this component asks for them, keeps the
// columns' widths, and handles the mouse and the keyboard. It is behind memo:
// what happens elsewhere in the window — a notification, the progress bar, the
// counters, typing in the filter — does not draw it.
function ConfigTable(p: Props) {
  const { store, view, reloadKey, total, tabTotal, sel, lit, loading, tt, setMenu } = p
  const { tab, sort, filter, protos } = view
  useSyncExternalStore(store.subscribe, store.snapshot)

  const box = useRef<HTMLDivElement>(null)
  // Each tab keeps where it was scrolled to: the list used to open at the
  // previous tab's offset.
  const scrollByTab = useRef(new Map<string, number>())
  const pendingScroll = useRef<{ top: number; until: number } | null>(null)
  const shownTab = useRef('')
  // Dimmed while the rows of a tab opened for the first time are on their way.
  const [tabFade, setTabFade] = useState(false)
  const fadeTimer = useRef(0)
  const endTabFade = () => {
    if (fadeTimer.current) window.clearTimeout(fadeTimer.current)
    fadeTimer.current = 0
    setTabFade(false)
  }

  // ── the rows of the view ────────────────────────────────────────────
  // This effect comes before the one that fetches windows: that one asks the
  // store what is missing, and the store has to be in the new view by then.
  useEffect(() => {
    const viewKey = [tab, sort, filter, protos.join(',')].join('\u0000')
    const left = shownTab.current
    const { switched, kept } = store.enter(tab, viewKey, { total, stats: p.stats() })
    if (switched) {
      if (left && box.current) scrollByTab.current.set(left, box.current.scrollTop)
      shownTab.current = tab
      // The held count and header figures until the fresh ones land: the header
      // used to show the previous tab's for a frame or two ("0" on the way from
      // an empty SOURCES).
      if (kept) {
        p.setTotal(kept.total)
        if (kept.stats) p.setStats(kept.stats)
      }
      // Where this tab was left, or its top the first time — applied by the
      // layout effect below once the list has the height to hold it.
      pendingScroll.current = { top: scrollByTab.current.get(tab) ?? 0, until: Date.now() + 400 }
      if (kept) endTabFade()
      else {
        if (fadeTimer.current) window.clearTimeout(fadeTimer.current)
        setTabFade(true)
        // Never left dim: an empty tab has no window to wait for.
        fadeTimer.current = window.setTimeout(endTabFade, 600)
      }
    }
    store.changed()
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [view, reloadKey])

  // A tab's remembered offset, put back on the first render tall enough for it:
  // a stashed tab gets its row count in the render after the switch, and setting
  // the offset before that clamps it to the previous tab's height. Given up
  // after a moment so a list that has since become shorter does not hold the
  // scrollbar.
  useLayoutEffect(() => {
    const to = pendingScroll.current
    const tw = box.current
    if (!to || !tw) return
    if (Date.now() > to.until) {
      pendingScroll.current = null
      return
    }
    if (Math.abs(tw.scrollTop - to.top) >= 1) tw.scrollTop = to.top
    if (Math.abs(tw.scrollTop - to.top) < 1) pendingScroll.current = null
  })

  // A row is as tall as its tallest control plus the cell padding, and those
  // controls follow the text size setting — so the row follows it too: 33px at
  // the default 13px, as it always was. A fixed 33 left a larger text spilling
  // out of its row.
  // A touch screen gets taller rows to match its larger row buttons (style.css,
  // "Fingers").
  const coarse = useCoarsePointer()
  const rowH = Math.round((ROW_H * (p.fontSize || 13)) / 13) + (coarse ? ROW_TOUCH_EXTRA : 0)
  const virtualizer = useVirtualizer({
    count: total,
    getScrollElement: () => box.current,
    estimateSize: () => rowH,
    overscan: 14,
  })
  // Sizes it already holds were estimated at the old height.
  useEffect(() => {
    virtualizer.measure()
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [rowH])
  const items = virtualizer.getVirtualItems()

  useEffect(() => {
    if (items.length === 0) return
    const seq = store.seq
    for (const w of store.wanted(items[0].index, items[items.length - 1].index)) {
      // Rows held for the view before stay drawn until these take their place.
      ConfigService.Window(tab, sort, filter, protos, w, WINDOW).then((rows) => {
        if (store.land(w, seq, tab, rows ?? []) && fadeTimer.current) endTabFade()
      })
    }
  }, [items, total, view, reloadKey])

  // A test's result for one configuration goes onto its row. STRICTLY for this
  // tab: a test running on tab A must never rewrite tab B's rows (indices
  // collide across tabs!).
  useWailsEvent('entry_update', (e: any) => {
    const u = e?.data?.payload
    if (!u || typeof u.index !== 'number') return
    if (e?.data?.tab && e.data.tab !== tab) return
    store.patch(u)
    p.onResult()
    resortSoon()
  })
  // The order depends on the results a test is producing, and a result only
  // patches its row in place. Sorted by one of these columns the windows are
  // asked for again, so rows re-order as results arrive; the rows on screen stay
  // while they do. The field decides, not the direction: "speed:desc" (and
  // stability, which a test adds to) depend on results just as much as "speed"
  // does, and compared as whole strings they were left in the order the run
  // started with.
  const resortTimer = useRef(0)
  const resortSoon = () => {
    if (resortTimer.current || !['ping', 'speed', 'stab', 'exit'].includes(sort.split(':')[0])) return
    resortTimer.current = window.setTimeout(() => {
      resortTimer.current = 0
      p.reload()
    }, 200)
  }

  // ── columns ─────────────────────────────────────────────────────────
  const columns = useColumns(p.tabColumns, p.applySettings, {
    tab,
    total,
    loading: !!loading,
    lang: p.lang,
    fontSize: p.fontSize,
    connStatus: lit.status,
    connRaw: lit.connRaw,
  })
  const [colMenu, setColMenu] = useState<{ right: number; top: number } | null>(null)

  // ── moving rows ─────────────────────────────────────────────────────
  const drag = useRowDrag(box, store, sel, p.onMove)
  const grip: Grip = tab === 'main' ? '' : sort !== 'idx' ? 'sorted' : loading ? 'busy' : 'on'

  // ── keyboard ────────────────────────────────────────────────────────
  // The table could only be used with a mouse: no row took the focus, so a
  // keyboard could select nothing, connect to nothing and open no menu. The
  // table itself takes the focus now (one Tab stop, not one per row — a list of
  // thousands would be thousands of stops) and these keys work on the row the
  // keyboard is on: arrows, Page Up/Down, Home/End to move (Shift adds to the
  // selection), Space to add or remove a row, Enter to connect, the menu key or
  // Shift+F10 for the row menu.
  //
  // The row the keyboard is on, as a position in the current view (not a
  // config index: the arrows walk the list as it is sorted and filtered).
  // -1 until a key moves it; a click puts it back to -1 and the next arrow
  // starts from the row that was clicked.
  const [kbdPos, setKbdPos] = useState(-1)
  const kbdNow = useRef(-1)
  const connect = useEvent((r: HeldRow) => {
    // On the one that is connected, a double click breaks nothing off, unless
    // there is something for it to apply.
    if (lit.status === 'connected' && lit.connRaw === r.raw) {
      if (lit.outdated) p.onReconnect()
      return
    }
    p.onConnect(r.index, r.raw)
  })
  const rowAtPos = (at: number, then: (r: HeldRow) => void, tries = 30) => {
    const r = store.rows.get(at)
    if (r) then(r)
    // Not loaded yet — the scroll that brought it into view asks for it.
    else if (tries > 0) setTimeout(() => rowAtPos(at, then, tries - 1), 50)
  }
  const openRowMenuAt = (r: HeldRow) => {
    const el = document.querySelector<HTMLElement>(`#tbl .grow[data-idx="${r.index}"]`)
    const b = el?.getBoundingClientRect()
    sel.onlyIfOut(r)
    openMenuFromKeyboard(true)
    setMenu({ kind: 'row', x: b ? b.left + 40 : 80, y: b ? b.bottom : 120, idx: r.index })
  }
  const onGridKey = (e: KeyboardEvent<HTMLDivElement>) => {
    if (e.target !== e.currentTarget || total === 0) return
    let cur = kbdNow.current
    if (cur < 0 || cur >= total) cur = Math.max(0, sel.anchor.current === null ? -1 : store.positionOf(sel.anchor.current))
    const page = Math.max(1, Math.floor((box.current?.clientHeight || rowH * 10) / rowH) - 1)
    let next = cur
    switch (e.key) {
      case 'ArrowDown':
        next = kbdNow.current < 0 && sel.anchor.current === null ? 0 : cur + 1
        break
      case 'ArrowUp':
        next = cur - 1
        break
      case 'PageDown':
        next = cur + page
        break
      case 'PageUp':
        next = cur - page
        break
      case 'Home':
        next = 0
        break
      case 'End':
        next = total - 1
        break
      case 'Enter':
        e.preventDefault()
        rowAtPos(cur, connect)
        return
      case ' ':
        e.preventDefault()
        rowAtPos(cur, sel.toggle)
        return
      case 'ContextMenu':
      case 'F10':
        if (e.key === 'F10' && !e.shiftKey) return
        e.preventDefault()
        rowAtPos(cur, openRowMenuAt)
        return
      default:
        return
    }
    e.preventDefault()
    next = Math.max(0, Math.min(total - 1, next))
    kbdNow.current = next
    setKbdPos(next)
    virtualizer.scrollToIndex(next, { align: 'auto' })
    const extend = e.shiftKey
    rowAtPos(next, (r) => {
      if (kbdNow.current !== next) return // another key moved on meanwhile
      if (extend) sel.add(r)
      else {
        sel.only(r)
        sel.anchor.current = r.index
      }
    })
  }

  // ── what a row asks for ─────────────────────────────────────────────
  const press = useLongPress()
  const openRowMenu = useEvent((r: HeldRow, x: number, y: number) => {
    sel.onlyIfOut(r)
    setMenu({ kind: 'row', x, y, idx: r.index })
  })
  const act: RowActions = {
    click: useEvent((r, e) => {
      if (press.consume()) return
      kbdNow.current = -1
      setKbdPos(-1)
      sel.click(r.index, e)
    }),
    hold: useEvent((r, e) => press.begin(e, (x, y) => openRowMenu(r, x, y))),
    holdProps: press.cancelProps,
    menu: openRowMenu,
    connect,
    history: useEvent((r) => p.onHistory(r.index, r.raw || '')),
    test: useEvent((r, what) => p.runTest(TestService[what](r.index, r.raw || ''))),
    copy: useEvent((r) => {
      copyText(r.raw)
      p.flashCopied([r.index])
    }),
    drag: useEvent((r, e) => drag.start(e, r)),
    rename: useEvent((name) => {
      if (p.renaming && name?.trim()) ConfigService.RenameEntry(p.renaming.idx, p.renaming.raw, name.trim())
      p.setRenaming(null)
    }),
  }
  const actions = useRef(act).current // every function in it is the same for good

  // ── the rows in the session ─────────────────────────────────────────
  const connected = lit.status === 'connected'
  const isLit = (r: HeldRow): boolean => {
    if (!connected && lit.status !== 'connecting') return false
    if (lit.chainKeys.includes(r.key)) return true
    return !!lit.connKey && lit.connKey === r.key
  }
  const chain = lit.chainRaws
  // A hop of a chain is part of the session, and only its last one, the exit,
  // carries the button that ends it.
  const isHop = (r: HeldRow) => !!r.raw && chain.includes(r.raw) && r.raw !== chain[chain.length - 1]

  const padTop = items.length > 0 ? items[0].start : 0
  const padBottom = items.length > 0 ? virtualizer.getTotalSize() - items[items.length - 1].end : 0
  const renderRow = (pos: number) => {
    const r = store.rows.get(pos)
    const litHere = !!r && isLit(r)
    return (
      <ConfigRow
        key={r ? r.index : 'p' + pos}
        r={r}
        pos={pos}
        height={rowH}
        cols={columns.cols}
        act={actions}
        tt={tt}
        mode={p.mode}
        onConnect={p.onConnect}
        selected={!!r && sel.selected.has(r.index)}
        stale={!!r && store.stale(r)}
        isNew={!!r && store.isNew(tab, r.index)}
        last={!!r && !!p.lastKey && r.key === p.lastKey}
        exit={!!r && !!p.exitKey && r.key === p.exitKey}
        lit={litHere ? (lit.mode === 'tun' ? 'tun' : 'proxy') : ''}
        on={litHere && connected ? (isHop(r!) ? 'hop' : 'on') : ''}
        moving={!!r && !!drag.moving?.has(r.index)}
        drop={r && drag.dropAt?.idx === r.index ? (drag.dropAt.after ? 'after' : 'before') : ''}
        kbd={!!r && pos === kbdPos}
        renaming={!!r && p.renaming?.idx === r.index}
        copied={!!r && p.copied.has(r.index)}
        grip={grip}
      />
    )
  }

  return (
    <>
      {colMenu && (
        <ColumnsMenu
          at={colMenu}
          order={columns.order}
          hidden={columns.hidden}
          tt={tt}
          onChange={columns.setTabColumns}
          onReset={columns.resetTabColumns}
          onClose={() => setColMenu(null)}
        />
      )}
      {!loading && total > 0 && (
        <div className={'thw' + (tabFade && !crossfadeOK() ? ' tab-fade' : '')}>
          <TableHead
            columns={columns}
            sort={sort}
            setSort={p.setSort}
            menuOpen={!!colMenu}
            onMenu={(at) => setColMenu((cur) => (cur ? null : at))}
          />
        </div>
      )}
      <div
        className={'tw' + (tabFade ? (crossfadeOK() ? ' tab-wait' : ' tab-fade') : '')}
        ref={box}
        onScroll={(e) => {
          // The heading row lives outside the scrolling box: it is moved along.
          const head = document.querySelector('.thw') as HTMLElement | null
          if (head && head.scrollLeft !== e.currentTarget.scrollLeft) head.scrollLeft = e.currentTarget.scrollLeft
        }}
        onContextMenu={(e) => {
          // A row handles its own menu; this one is for the space around
          // them. The test asked for a <tr>, which is what a row was before
          // the table became a grid — so it never matched, this handler ran
          // after the row's, and the row's menu was replaced by the short one
          // for empty space.
          if ((e.target as HTMLElement).closest('.grow')) return
          if (tab === 'main') return
          e.preventDefault()
          setMenu({ kind: 'empty', x: e.clientX, y: e.clientY })
        }}
      >
        {hasMessage(p) ? (
          <TableMessage
            tab={tab}
            total={total}
            tabTotal={tabTotal}
            loading={loading}
            actTab={p.actTab}
            srcErr={p.srcErr}
            sourcesOff={p.sourcesOff}
            tt={tt}
            onTabSettings={p.onTabSettings}
            onAddConfig={p.onAddConfig}
            onPaste={p.onPaste}
            onClearFilter={p.clearFilter}
          />
        ) : (
          <div
            id="tbl"
            className="gtable"
            role="grid"
            aria-rowcount={total}
            aria-label="Configurations"
            aria-multiselectable
            tabIndex={0}
            aria-activedescendant={kbdPos >= 0 && kbdPos < total ? 'grow-' + kbdPos : undefined}
            onKeyDown={onGridKey}
          >
            {padTop > 0 && <div className="vspacer" style={{ height: padTop }} />}
            {items.map((vi) => renderRow(vi.index))}
            {padBottom > 0 && <div className="vspacer" style={{ height: padBottom }} />}
          </div>
        )}
      </div>
    </>
  )
}

export default memo(ConfigTable)
