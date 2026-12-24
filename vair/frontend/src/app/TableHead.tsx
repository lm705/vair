import type { ReactNode } from 'react'
import type { Sort, SortCol } from './types'
import type { Columns } from './useColumns'

// The sortable headings by the class their cells carry: what each sorts by, and
// its word. English, like every heading of the main window.
const HEADINGS: Record<string, { col: SortCol; label: string }> = {
  cpr: { col: 'type', label: 'Type' },
  cn: { col: 'name', label: 'Name' },
  ch: { col: 'host', label: 'Host' },
  ct: { col: 'transport', label: 'Transport' },
  cs: { col: 'security', label: 'Security' },
  cp2: { col: 'ping', label: 'Ping' },
  cst: { col: 'stab', label: 'Stability' },
  csp: { col: 'speed', label: 'Speed' },
  cip: { col: 'exit', label: 'Exit IP' },
}

// The heading row of the table. It stands outside the scrolling box, so the
// scrollbar runs along the rows and not across the headings; header and rows
// are two grids reading the same track list (columnfit.ts).
//
// Left click cycles a column: natural → reversed → off (original order).
// Natural means A→Z for the text columns, fastest-first for ping and speed.
// Right click clears the sort from any state.
export default function TableHead({
  columns,
  sort,
  setSort,
  menuOpen,
  onMenu,
}: {
  columns: Columns
  sort: Sort
  setSort: (s: Sort) => void
  menuOpen: boolean
  onMenu: (at: { right: number; top: number }) => void
}) {
  const sortable = (cls: string, resizer: ReactNode) => {
    const { col, label } = HEADINGS[cls]
    const active = sort === col || sort === `${col}:desc`
    const desc = sort === `${col}:desc`
    return (
      <div
        key={cls}
        className={'gh ' + cls + ' sortable' + (active ? ' sorted' : '')}
        onClick={() => setSort(sort === col ? `${col}:desc` : desc ? 'idx' : col)}
        onContextMenu={(e) => {
          e.preventDefault()
          e.stopPropagation()
          setSort('idx')
        }}
        title={
          active
            ? desc
              ? 'Sorted in reverse — click or right-click to clear'
              : 'Sorted — click to reverse, right-click to clear'
            : 'Click to sort, right-click to clear'
        }
      >
        <span className="th-label">{label}</span>
        <span className="th-arrow">{active ? (desc ? '▾' : '▴') : ''}</span>
        {resizer}
      </div>
    )
  }
  // The handle on a heading's right edge: every column but ACTIONS. A
  // double-click gives the column its automatic width back, and NAME takes up
  // the difference.
  const resizer = (cls: string) => {
    if (cls === 'ca') return null
    return (
      <span
        className="col-rz"
        title="Drag to change the width · double-click: automatic width"
        onClick={(e) => e.stopPropagation()}
        onPointerDown={(e) => columns.startColResize(e, cls)}
        onDoubleClick={(e) => {
          e.stopPropagation()
          columns.clearColWidth(cls)
          columns.refit()
        }}
      />
    )
  }
  // The column menu's only way in: a right click on a heading clears the
  // sort, as it always has. It sits in the ACTIONS heading, which is held at
  // the window's right edge when the table scrolls sideways.
  const menuButton = (
    <button
      type="button"
      className={'col-btn' + (menuOpen ? ' on' : '')}
      title="Columns: show, hide, order"
      aria-label="Columns"
      aria-haspopup="menu"
      aria-expanded={menuOpen}
      onMouseDown={(e) => e.stopPropagation()}
      onClick={(e) => {
        const r = (e.currentTarget as HTMLElement).getBoundingClientRect()
        onMenu({ right: r.right, top: r.bottom + 4 })
      }}
    >
      ▥
    </button>
  )
  return (
    <div className="grow ghead" role="row">
      {columns.cols.shown.map((cls) => {
        if (cls === 'ci')
          return (
            <div key="ci" className="gh ci">
              <span className="th-label">#</span>
              {resizer(cls)}
            </div>
          )
        if (cls === 'ca')
          return (
            <div key="ca" className="gh ca">
              Actions
              {menuButton}
            </div>
          )
        return sortable(cls, resizer(cls))
      })}
    </div>
  )
}
