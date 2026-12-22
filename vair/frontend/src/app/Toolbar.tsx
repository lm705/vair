import { useLayoutEffect, useRef } from 'react'
import type { Dispatch, PointerEvent as RPointerEvent, SetStateAction } from 'react'
import { TabService } from '../../bindings/vair/internal/services'
import { openMenuFromKeyboard } from '../FloatingMenu'
import { InfoDot } from '../hints'
import { FILTER_HELP, FILTER_TITLE, PROTOS } from '../tablefilter'
import type { Menu, TT } from './types'
import { useLongPress } from './useLongPress'
import { useWindowWidth } from './useWindowWidth'

// Tab bar → dropdown thresholds: more than this many rows, or a row that can no
// longer fit this many tabs.
const TAB_MAX_ROWS = 5
const TAB_MIN_PER_ROW = 3

export type Anchor = { x: number; y: number }

type Props = {
  tabs: any[] // the ones that are shown
  activeTab: string
  switchTab: (id: string) => void
  createTab: () => void
  setTabs: Dispatch<SetStateAction<any[]>>
  allTabs: any[]
  setMenu: (m: Menu) => void
  tabList: Anchor | null // the drop-down list of a compact strip
  setTabList: Dispatch<SetStateAction<Anchor | null>>
  typeList: Anchor | null // the type filter's list
  setTypeList: (a: Anchor | null) => void
  filterText: string
  setFilterText: (s: string) => void
  protos: string[]
  count: string // "in view / in the tab" while something is filtered out
  tt: TT
}

// The strip over the table: the tabs at the left, the filter at the right.
export default function Toolbar({
  tabs,
  activeTab,
  switchTab,
  createTab,
  setTabs,
  allTabs,
  setMenu,
  tabList,
  setTabList,
  typeList,
  setTypeList,
  filterText,
  setFilterText,
  protos,
  count,
  tt,
}: Props) {
  const press = useLongPress()
  const winW = useWindowWidth()
  // The 'compact' classes are managed directly on the nodes (their React
  // classNames are static, so React never overwrites them).
  const tabBarRef = useRef<HTMLDivElement>(null)
  const toolbarRef = useRef<HTMLDivElement>(null)

  // When every tab button would sit on its own wrapped row, the strip folds into
  // a dropdown trigger. Measured with compact OFF, then re-applied synchronously before paint — no flicker, no oscillation.
  useLayoutEffect(() => {
    const bar = tabBarRef.current
    const tbar = toolbarRef.current
    if (!bar || !tbar) return
    bar.classList.remove('compact')
    tbar.classList.remove('compact')
    const btns = bar.querySelectorAll('.tab-btn')
    let compact = false
    if (btns.length >= 2) {
      // Group the buttons by their row (offsetTop) to get both the row count and
      // how many tabs each row holds.
      const perRow = new Map<number, number>()
      btns.forEach((b) => {
        const top = (b as HTMLElement).offsetTop
        perRow.set(top, (perRow.get(top) ?? 0) + 1)
      })
      const rows = perRow.size
      const widestRow = Math.max(...perRow.values())
      // Collapse into the dropdown when the tabs would need MORE than
      // TAB_MAX_ROWS rows, or when a row can no longer hold TAB_MIN_PER_ROW
      // tabs — at that point the bar is a tall stack of near-single tabs, which
      // the dropdown does better. (The second rule is what actually fires on a
      // narrow window: the layout floor stops the bar from ever growing to six
      // rows.) Only meaningful once there are enough tabs to fill a row.
      if (rows > TAB_MAX_ROWS || (btns.length >= TAB_MIN_PER_ROW && widestRow < TAB_MIN_PER_ROW))
        compact = true
    }
    if (compact) {
      bar.classList.add('compact')
      tbar.classList.add('compact')
    } else if (tabList) {
      setTabList(null)
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [tabs, activeTab, winW])

  // Reordering tabs by hand, with the pointer: HTML5 drag and drop is unreliable
  // inside the webview. A move of more than 4 px is a drag; dropped over another
  // tab it reorders, and a plain click still switches.
  // suppressTabClickRef: after a real drag, swallow the click that mouseup fires
  // so releasing on the source tab doesn't also "switch".
  const suppressTabClickRef = useRef(false)
  const startTabDrag = (e: RPointerEvent, dragId: string) => {
    // Pointer capture routes every move/up to this element even when the cursor
    // leaves it — far more reliable than document mouse listeners inside WebView2
    // (where the Wails drag runtime and lost mouse-capture can eat the events).
    const el = e.currentTarget as HTMLElement
    const startX = e.clientX
    const startY = e.clientY
    let moved = false
    try {
      el.setPointerCapture(e.pointerId)
    } catch {
      /* ignore */
    }
    const clearMarks = () =>
      document.querySelectorAll('.tab-btn').forEach((tb) => tb.classList.remove('dragging', 'drag-over'))
    const tabUnder = (x: number, y: number): HTMLElement | null =>
      (document.elementFromPoint(x, y) as HTMLElement | null)?.closest('.tab-btn') as HTMLElement | null
    const onMove = (me: PointerEvent) => {
      if (!moved && (Math.abs(me.clientX - startX) > 4 || Math.abs(me.clientY - startY) > 4)) {
        moved = true
        el.classList.add('dragging')
      }
      if (!moved) return
      document.querySelectorAll('.tab-btn').forEach((tb) => tb.classList.remove('drag-over'))
      const tbtn = tabUnder(me.clientX, me.clientY)
      if (tbtn && tbtn.dataset.id !== dragId) tbtn.classList.add('drag-over')
    }
    const onUp = (ue: PointerEvent) => {
      el.removeEventListener('pointermove', onMove)
      el.removeEventListener('pointerup', onUp)
      el.removeEventListener('pointercancel', onUp)
      try {
        el.releasePointerCapture(ue.pointerId)
      } catch {
        /* ignore */
      }
      clearMarks()
      if (!moved) return
      suppressTabClickRef.current = true
      const tbtn = tabUnder(ue.clientX, ue.clientY)
      const toId = tbtn?.dataset.id
      if (!toId || toId === dragId) return
      const ids = allTabs.map((t) => t.id)
      const fi = ids.indexOf(dragId)
      const ti = ids.indexOf(toId)
      if (fi < 0 || ti < 0) return
      ids.splice(fi, 1)
      ids.splice(ti, 0, dragId)
      setTabs((prev) => ids.map((id) => prev.find((t) => t.id === id)!).filter(Boolean))
      TabService.Reorder(ids)
    }
    el.addEventListener('pointermove', onMove)
    el.addEventListener('pointerup', onUp)
    el.addEventListener('pointercancel', onUp)
  }
  const activeMenu = (x: number, y: number) => {
    const act = allTabs.find((t) => t.id === activeTab)
    if (act) setMenu({ kind: 'tab', x, y, tab: act })
  }

  return (
    <div className="toolbar" id="toolbar" ref={toolbarRef}>
      <div className="tab-bar" id="tab-bar" ref={tabBarRef}>
        <button
          className="tab-dd-trigger"
          id="tab-dd-trigger"
          title="Switch tab"
          onClick={(e) => {
            e.stopPropagation()
            // A long press already opened the tab menu; the release must not
            // also drop the tab list on top of it.
            if (press.consume()) return
            const r = (e.currentTarget as HTMLElement).getBoundingClientRect()
            openMenuFromKeyboard(e.detail === 0) // Enter or Space, not a click
            setTabList((dd) => (dd ? null : { x: r.left, y: r.bottom + 4 }))
          }}
          onContextMenu={(e) => {
            e.preventDefault()
            activeMenu(e.clientX, e.clientY)
          }}
          onPointerDown={(e) => press.begin(e, activeMenu)}
          {...press.cancelProps}
        >
          <span className="tab-dd-name">{allTabs.find((t) => t.id === activeTab)?.name || ''}</span>
          <span className="tab-dd-caret">▾</span>
        </button>
        {tabs.map((tb) => (
          <button
            key={tb.id}
            data-id={tb.id}
            className={'tab-btn' + (tb.id === activeTab ? ' active' : '')}
            onPointerDown={(e) => {
              if (e.button === 0) startTabDrag(e, tb.id)
              press.begin(e, (x, y) => setMenu({ kind: 'tab', x, y, tab: tb }))
            }}
            {...press.cancelProps}
            onClick={() => {
              if (press.consume()) return
              if (suppressTabClickRef.current) {
                suppressTabClickRef.current = false
                return
              }
              switchTab(tb.id)
            }}
            onContextMenu={(e) => {
              e.preventDefault()
              setMenu({ kind: 'tab', x: e.clientX, y: e.clientY, tab: tb })
            }}
            onKeyDown={(e) => {
              if (e.key !== 'ContextMenu' && !(e.shiftKey && e.key === 'F10')) return
              e.preventDefault()
              const b = e.currentTarget.getBoundingClientRect()
              openMenuFromKeyboard(true)
              setMenu({ kind: 'tab', x: b.left, y: b.bottom + 2, tab: tb })
            }}
          >
            <span className="tab-label">{tb.name}</span>
          </button>
        ))}
        <button className="tab-add" title="New tab (Ctrl+V to paste configs)" onClick={createTab}>
          +
        </button>
      </div>
      <div className="toolbar-right">
        <span className="tl tl-lbl">filter</span>
        <input
          className="finput"
          id="fi"
          placeholder="name / host / type / transport…"
          title={tt(FILTER_TITLE)}
          value={filterText}
          onChange={(e) => setFilterText(e.target.value)}
          spellCheck={false}
        />
        {/* The filter has no paragraph anywhere to hide, so its mark does not
              come and go with the descriptions setting. It sits after the box
              rather than before it: the label names the box, and a mark between
              the two would read as belonging to neither. */}
        <InfoDot className="tl-i" desc={FILTER_HELP} />
        <span id="fc" style={{ fontSize: 11, color: 'var(--dim)' }}>
          {count}
        </span>
        <span className="tl tl-lbl" style={{ marginLeft: 6 }}>
          type
        </span>
        {/* Type filter as a dropdown (same pattern as the compact tab picker):
                  the trigger shows the current selection, the menu keeps ctrl+click
                  multi-select. */}
        <button
          className={'proto-dd-trigger' + (protos.length ? ' on' : '')}
          id="proto-dd-trigger"
          title="Click to filter by one type. Ctrl+click to multi-select."
          onClick={(e) => {
            if (typeList) {
              setTypeList(null)
              return
            }
            // The trigger sits at the RIGHT edge of the toolbar, so anchor the
            // menu to its right side and clamp it inside the viewport (a
            // left-anchored menu ran off the window).
            const r = (e.currentTarget as HTMLElement).getBoundingClientRect()
            const W = 150 // keep in sync with .proto-dd-menu min-width
            const x = Math.max(6, Math.min(r.right - W, window.innerWidth - W - 6))
            openMenuFromKeyboard(e.detail === 0) // Enter or Space, not a click
            setTypeList({ x, y: r.bottom + 2 })
          }}
        >
          <span className="proto-dd-name">
            {protos.length === 0
              ? 'all'
              : protos.length <= 2
                ? protos.map((v) => PROTOS.find(([, val]) => val === v)?.[0] || v).join(', ')
                : protos.length + ' selected'}
          </span>
          <span className="proto-dd-caret">▾</span>
        </button>
      </div>
    </div>
  )
}
