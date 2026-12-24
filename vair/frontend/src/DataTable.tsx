// The table both panels use: fixed to the width of its box, columns dragged by
// trading width with the neighbour on the other side of the line, a heading that
// stays put and sorts on click, and column lines drawn once down the whole box
// so an empty table still has columns.
//
// It lives here rather than in one of the panels because there is no version of
// "the connections table but slightly different" worth maintaining: the service
// check asks a different question of different data, and a person reading either
// one should not have to learn two tables.
import { useEffect, useMemo, useRef, useState } from 'react'

// A column: how to head it, how wide it starts, how to read a value out of a
// row for sorting, and how to draw it.
export type Col<T> = {
  id: string
  label: string
  // frac is the share of the table's width this column starts with. They sum to
  // 1 per table — that is what keeps the table exactly as wide as the panel.
  frac: number
  num?: boolean
  sort: (r: T) => number | string
  // descFirst: the first click sorts largest first, as the main table does for
  // what is read as "how much" — traffic, a count. The second click reverses,
  // the third clears.
  descFirst?: boolean
  cell: (r: T) => React.ReactNode
  title?: (r: T) => string
  cls?: (r: T) => string
}

// Widths are remembered as fractions, not pixels. A pixel width saved on a wide
// screen is wider than the panel on a narrow one, and the table would arrive
// already overflowing; a fraction is right on both. Keyed by table and column,
// because the two are read for different things and dragging one used to resize
// the other.
const WIDTH_KEY = 'table.widths.v1'
const SORT_KEY = 'table.sort.v1'
const MIN_FRAC = 0.05 // a column narrower than this is a column you cannot read

function loadJSON<T>(key: string, fallback: T): T {
  try {
    const raw = localStorage.getItem(key)
    return raw ? { ...fallback, ...JSON.parse(raw) } : fallback
  } catch {
    return fallback
  }
}

// normaliseFracs makes a column set add up to exactly one, whatever it was.
//
// It has to, and by more than tidiness: the browser scales percentage column
// widths that overflow, so a set summing to 1.06 gives columns 6% narrower than
// the numbers say — while the lines drawn between them are placed by those same
// numbers, and land progressively further right than the columns they divide.
// A saved layout from an older build, or a column added to a table, both arrive
// here first.
function normaliseFracs<T>(cols: Col<T>[], f: Record<string, number>): Record<string, number> {
  let total = 0
  for (const c of cols) total += f[c.id] ?? c.frac
  if (total <= 0) total = 1
  const out: Record<string, number> = {}
  for (const c of cols) out[c.id] = (f[c.id] ?? c.frac) / total
  return out
}

function saveJSON(key: string, value: unknown) {
  try {
    localStorage.setItem(key, JSON.stringify(value))
  } catch {
    /* a browser that refuses storage still gets a working table */
  }
}

export default function DataTable<T>({
  tableId,
  cols,
  data,
  rowKey,
  empty,
}: {
  tableId: string
  cols: Col<T>[]
  data: T[]
  rowKey: (r: T) => string
  empty: string
}) {
  const [fracs, setFracs] = useState<Record<string, number>>(() => {
    const saved = loadJSON<Record<string, Record<string, number>>>(WIDTH_KEY, {})[tableId]
    const base: Record<string, number> = {}
    for (const c of cols) base[c.id] = c.frac
    return normaliseFracs(cols, saved ? { ...base, ...saved } : base)
  })
  const [sort, setSort] = useState<{ col: string; desc: boolean } | null>(
    () => loadJSON<Record<string, { col: string; desc: boolean } | null>>(SORT_KEY, {})[tableId] || null,
  )
  // The column SET can change while the table is open — the service check adds
  // and removes a column each time a service is ticked. The fractions then no
  // longer add to one: the survivors keep their saved share and the newcomers
  // arrive with a default, so the total drifts, the browser scales the columns
  // to fit, and the lines drawn from the raw numbers march off to the right of
  // the columns they divide and out of the box. Renormalised whenever the set
  // changes, which is what keeps that impossible.
  const colIDs = cols.map((c) => c.id).join('\u0000')
  useEffect(() => {
    setFracs((f) => normaliseFracs(cols, f))
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [colIDs])

  const wrapRef = useRef<HTMLDivElement>(null)
  // The width the columns are measured against, in pixels. Measured rather than
  // expressed as a percentage: the lines are drawn outside the scrolling box and
  // the box is narrower than its frame by its border and the reserved scrollbar
  // gutter, so a percentage of the frame lands a dozen pixels off.
  const [boxW, setBoxW] = useState(0)
  // The heading's height, for the line under it — which is drawn in the overlay
  // for the same reason the vertical ones are: a sticky heading is only as wide
  // as the CONTENT, so its own border stops short of the reserved scrollbar
  // gutter and the line appears cut off at the right. The overlay spans the box.
  const [headH, setHeadH] = useState(0)
  useEffect(() => {
    const el = wrapRef.current
    if (!el) return
    const measure = () => {
      setBoxW(el.clientWidth)
      const th = el.querySelector('thead')
      if (th) setHeadH(th.getBoundingClientRect().height)
    }
    measure()
    const ro = new ResizeObserver(measure)
    ro.observe(el)
    const th = el.querySelector('thead') // grows with the font size
    if (th) ro.observe(th)
    return () => ro.disconnect()
  }, [])
  // The drag in flight: which pair of columns, where it started, and the two
  // fractions at that moment. Held in a ref so the move handler does not need to
  // be re-bound on every pixel.
  const drag = useRef<{ left: string; right: string; x: number; lw: number; rw: number; total: number } | null>(null)

  useEffect(() => {
    const move = (e: MouseEvent) => {
      const d = drag.current
      if (!d || d.total <= 0) return
      let df = (e.clientX - d.x) / d.total
      // Neither side may collapse: the movement is clamped, not the result, so
      // the pointer and the edge stay together right up to the limit.
      df = Math.max(MIN_FRAC - d.lw, Math.min(d.rw - MIN_FRAC, df))
      setFracs((f) => ({ ...f, [d.left]: d.lw + df, [d.right]: d.rw - df }))
    }
    const up = () => {
      if (!drag.current) return
      drag.current = null
      setFracs((f) => {
        const all = loadJSON<Record<string, Record<string, number>>>(WIDTH_KEY, {})
        saveJSON(WIDTH_KEY, { ...all, [tableId]: f })
        return f
      })
    }
    window.addEventListener('mousemove', move)
    window.addEventListener('mouseup', up)
    return () => {
      window.removeEventListener('mousemove', move)
      window.removeEventListener('mouseup', up)
    }
  }, [tableId])

  const sortBy = (next: { col: string; desc: boolean } | null) => {
    saveJSON(SORT_KEY, { ...loadJSON<Record<string, unknown>>(SORT_KEY, {}), [tableId]: next })
    setSort(next)
  }
  const cycle = (id: string) => {
    const first = !!cols.find((c) => c.id === id)?.descFirst
    if (!sort || sort.col !== id) sortBy({ col: id, desc: first })
    else sortBy(sort.desc === first ? { col: id, desc: !first } : null)
  }

  const sorted = useMemo(() => {
    if (!sort) return data
    const col = cols.find((c) => c.id === sort.col)
    if (!col) return data
    const out = [...data]
    out.sort((a, b) => {
      const x = col.sort(a)
      const y = col.sort(b)
      // An empty value — a program that could not be told, a verdict not given
      // yet — goes to the bottom in both directions: sorting by a column is
      // asking to see what it holds, and a page of dashes answers nothing.
      if ((x === '') !== (y === '')) return x === '' ? 1 : -1
      const cmp = typeof x === 'number' && typeof y === 'number' ? x - y : String(x).localeCompare(String(y))
      return sort.desc ? -cmp : cmp
    })
    return out
  }, [data, sort, cols])

  // The column lines: drawn once, down the whole box, and the ONLY thing that
  // draws them — the cells have no right border of their own.
  //
  // They used to, and that was two answers to one question. A cell border stops
  // at the last row, so an empty table had a heading with nothing under it and
  // the lines seemed to grow as rows arrived; adding these on top then drew
  // every line twice, a pixel apart where the rounding disagreed, which is why
  // one table looked like it had thicker borders and the other extra ones.
  //
  // Outside the scrolling box rather than inside it, so they stay put when the
  // rows scroll and cover the heading too.
  let edge = 0
  const lines = cols.slice(0, -1).map((c) => {
    edge += fracs[c.id] ?? c.frac
    return <span key={c.id} style={{ left: Math.round(edge * boxW) }} />
  })

  return (
    <div className="conns-frame">
      <div className="conns-wrap" ref={wrapRef}>
        <table className="conns-table">
        <colgroup>
          {cols.map((c) => (
            <col key={c.id} style={{ width: (fracs[c.id] ?? c.frac) * 100 + '%' }} />
          ))}
        </colgroup>
        <thead>
          <tr>
            {cols.map((c, i) => {
              const active = sort?.col === c.id
              return (
                <th
                  key={c.id}
                  className={(c.num ? 'num ' : '') + 'sortable' + (active ? ' sorted' : '')}
                  onClick={() => cycle(c.id)}
                  onContextMenu={(e) => {
                    e.preventDefault()
                    sortBy(null)
                  }}
                >
                  <span className="th-label">{c.label}</span>
                  <span className="th-arrow">{active ? (sort?.desc ? '▾' : '▴') : ''}</span>
                  {/* The last column has no edge to pull: there is nothing to
                      its right to take the width from. */}
                  {i < cols.length - 1 && (
                    <span
                      className="col-grip"
                      onMouseDown={(e) => {
                        e.preventDefault()
                        e.stopPropagation()
                        const total = wrapRef.current?.clientWidth || 0
                        drag.current = {
                          left: c.id,
                          right: cols[i + 1].id,
                          x: e.clientX,
                          lw: fracs[c.id] ?? c.frac,
                          rw: fracs[cols[i + 1].id] ?? cols[i + 1].frac,
                          total,
                        }
                      }}
                    />
                  )}
                </th>
              )
            })}
          </tr>
        </thead>
        <tbody>
          {sorted.map((r) => (
            <tr key={rowKey(r)}>
              {cols.map((c) => (
                <td key={c.id} className={(c.num ? 'num ' : '') + (c.cls ? c.cls(r) : '')} title={c.title?.(r)}>
                  {c.cell(r)}
                </td>
              ))}
            </tr>
          ))}
        </tbody>
        </table>
      </div>
      <div className="conns-lines" aria-hidden="true" style={{ width: boxW }}>
        {lines}
      </div>
      {/* The line under the heading, drawn across the whole box — including the
          strip the scrollbar sits in, which the heading itself cannot reach. */}
      {headH > 0 && <div className="conns-headline" aria-hidden="true" style={{ top: headH }} />}
      {/* An empty table says so on a plain ground under the heading. As a row of
          the table it sat beneath the column lines, which are drawn above the
          whole box, and the lines ran through the words. */}
      {sorted.length === 0 && (
        <div className="conns-empty" style={{ top: headH + 1 }}>
          {empty}
        </div>
      )}
    </div>
  )
}
