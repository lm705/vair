import type { Row } from './types'

// The rows of the table, held outside React: which are here, which view they
// were fetched for, and which windows of the list are still to be asked for.
// The table is told when something changed and draws itself again; nothing else
// in the window does.
//
// No row of another view is ever shown as current, and none on screen is taken
// away before there is one to put in its place:
//
//  1. A change inside a tab (sort, filter, reload, paste, delete, the "loaded"
//     that follows a switch) keeps the rows on screen, marks every window stale
//     and fetches over them in place.
//  2. A switch of tab puts the rows of the tab being left aside, with their
//     count, and brings back the incoming tab's when they were fetched for the
//     same sort and filter — painted at once, and fetched again by rule 1.
//
// `seq` names the view. An answer for an older view is dropped, and its mark in
// `pending` is left alone: by then it belongs to the newer view's own fetch.

export const WINDOW = 200 // rows fetched per call

// A row as held here: _seq is the view it was fetched for, _tab the tab.
export type HeldRow = Row & { _seq?: number; _tab?: string }

type Stashed = { rows: Map<number, HeldRow>; total: number; stats: any; viewKey: string }

const STASHED_TABS = 8

export class RowStore {
  rows = new Map<number, HeldRow>() // position in the view → row
  seq = 0
  gen = 0 // goes up whenever the data or the view changed
  // The tab whose row count has come back: until then the table can still be
  // showing the message of the tab being left ("This tab is empty").
  countedTab = ''
  // Every index of the view in order, once something needed the whole of it.
  order: number[] | null = null
  place: Map<number, number> | null = null

  private tab = ''
  // Which view the rows in flight belong to. A re-sort is NOT a new view, and
  // treating it as one is what kept a speed-sorted table wrong until RELOAD:
  // every landing result bumped the order, every bump invalidated the window
  // fetch that was on its way back, and under a running AUTO the answers never
  // stopped being superseded. Only a real change of view — tab, sort, filter,
  // protocol — may discard rows that are already on their way.
  private viewKey = ''
  private fresh = new Set<number>()
  private pending = new Set<number>()
  private stash = new Map<string, Stashed>()
  // The windows last painted, so a re-sort knows which held rows are still
  // worth keeping.
  private visible: [number, number] | null = null
  private flashing = { tab: '', idxs: new Set<number>() }
  private version = 0
  private listeners = new Set<() => void>()

  subscribe = (fn: () => void) => {
    this.listeners.add(fn)
    return () => {
      this.listeners.delete(fn)
    }
  }
  snapshot = () => this.version
  changed() {
    this.version++
    for (const fn of this.listeners) fn()
  }

  // enter begins a view, or the same one again after its data changed. `left`
  // is the count and the figures on screen, put aside with the rows of a tab
  // being left. For a switch of tab it answers with what was held of the
  // incoming one, or null when there is nothing to paint yet.
  enter(tab: string, viewKey: string, left: { total: number; stats: any }): { switched: boolean; kept: Stashed | null } {
    this.gen++
    const leftKey = this.viewKey
    const leftSeq = this.seq
    if (this.viewKey !== viewKey) {
      this.viewKey = viewKey
      this.seq++
    }
    const switched = this.tab !== tab
    let kept: Stashed | null = null
    if (switched) {
      // Only the rows fetched for the view being left are put aside, with that
      // view: older ones were stale already.
      if (this.tab) {
        const rows = new Map<number, HeldRow>()
        for (const [p, r] of this.rows) if (r._seq === leftSeq) rows.set(p, r)
        this.stash.set(this.tab, { rows, total: left.total, stats: left.stats, viewKey: leftKey })
      }
      // Rows of the same sort, filter and types are current: they take this
      // view's mark and are painted as they are. With the old mark they counted
      // as stale and were drawn at half strength until the refetch landed — the
      // flicker on every switch to a tab seen before. Under another view they
      // are not used at all.
      const held = this.stash.get(tab)
      this.stash.delete(tab)
      if (held && held.viewKey === viewKey) {
        kept = held
        for (const r of held.rows.values()) r._seq = this.seq
      }
      this.rows = kept ? kept.rows : new Map()
      while (this.stash.size > STASHED_TABS) {
        // The tab left the longest ago: a Map keeps the order of insertion.
        this.stash.delete(this.stash.keys().next().value as string)
      }
      this.tab = tab
    }
    // Rows OUTSIDE the viewport are dropped. The order is worked out on the
    // backend for every result that lands, and only the visible windows are
    // fetched again; keeping the rest meant the table was put together from
    // several orders at once. Sorted by speed under a running AUTO that shows
    // as a list sorted in pieces, with dead configurations in the middle of the
    // fast ones — each piece correct for the order it was fetched under. A row
    // that briefly is not there yet is better than a row that is wrong.
    if (this.visible) {
      const [from, to] = this.visible
      for (const pos of [...this.rows.keys()]) {
        const w = Math.floor(pos / WINDOW) * WINDOW
        if (w < from || w > to) this.rows.delete(pos)
      }
    }
    this.fresh = new Set()
    this.pending.clear()
    this.order = null
    this.place = null
    return { switched, kept }
  }

  // wanted names the windows between two positions that have to be fetched for
  // this view, and marks them as on their way.
  wanted(first: number, last: number): number[] {
    const from = Math.floor(first / WINDOW) * WINDOW
    const to = Math.floor(last / WINDOW) * WINDOW
    this.visible = [from, to]
    const out: number[] = []
    for (let w = from; w <= to; w += WINDOW) {
      if (this.fresh.has(w) || this.pending.has(w)) continue
      this.pending.add(w)
      out.push(w)
    }
    return out
  }

  // land takes a fetched window in; false when the view has moved on since it
  // was asked for, and nothing was taken.
  land(w: number, seq: number, tab: string, got: Row[]): boolean {
    if (seq !== this.seq) return false
    this.pending.delete(w)
    got.forEach((r, i) => this.rows.set(w + i, Object.assign(r as HeldRow, { _seq: seq, _tab: tab })))
    // A window that comes back short is the end of the list — or a list that has
    // just become shorter. The positions it did not fill do not exist in this
    // view any more, and leaving the previous view's rows there is what put
    // phantom rows on the table: a configuration from a filtered list sitting
    // above the real ones, numbered as if it belonged, doing nothing when
    // clicked because its index was no longer in the tab.
    for (let i = got.length; i < WINDOW; i++) this.rows.delete(w + i)
    this.fresh.add(w)
    this.changed()
    return true
  }

  // stale: drawn, because blanking the table on every sort is worse, but not to
  // be acted on. The row was fetched for a view that is gone, and its index may
  // belong to another configuration now.
  stale(r: HeldRow): boolean {
    return r._seq !== undefined && r._seq !== this.seq
  }

  // find is the row with this index in the tab, if it is held.
  find(idx: number): HeldRow | null {
    for (const row of this.rows.values()) if (row.index === idx) return row
    return null
  }
  // positionOf is where in the view that row stands, or -1.
  positionOf(idx: number): number {
    for (const [p, row] of this.rows) if (row.index === idx) return p
    return -1
  }

  // patch puts a result of a test, or an edit, onto the row it is about.
  patch(p: any) {
    const pos = this.positionOf(p.index)
    if (pos < 0) return
    const row = this.rows.get(pos)!
    // Matched by the index; the raw may differ (a rename changes it). Every
    // field shown is taken, so a rename or an edited host appears too, not only
    // ping and speed.
    this.rows.set(pos, {
      ...row,
      raw: p.raw ?? row.raw,
      name: p.name ?? row.name,
      host: p.host ?? row.host,
      port: typeof p.port === 'number' ? p.port : row.port,
      net: p.network ?? row.net,
      sec: p.security ?? row.sec,
      proto: p.protocol ?? row.proto,
      ping: p.delay,
      speed: p.speed_mbps || 0,
      speed_live: p.speed_live || 0,
      ping_st: p.ping_status,
      speed_st: p.speed_status,
      ping_err: p.ping_err || '',
      speed_err: p.speed_err || '',
      exit_st: p.exit_status || '',
      exit_ip: p.exit_ip || '',
      exit_cc: p.exit_cc || '',
      exit_country: p.exit_country || '',
      exit_city: p.exit_city || '',
      exit_isp: p.exit_isp || '',
      exit_err: p.exit_err || '',
      // Absent when the config has no measurement history yet; keeping the old
      // value then is right, because nothing replaced it.
      stab: p.stab ?? row.stab,
    })
    this.changed()
  }

  // forget drops what was put aside for a tab whose data has changed since.
  forget(tab: string) {
    this.stash.delete(tab)
  }

  setOrder(list: number[]) {
    this.order = list
    this.place = new Map(list.map((ix, i) => [ix, i]))
  }

  // flash shows rows just added in green for a moment. The indices are one
  // tab's: in another they would light up rows that are not new.
  flash(tab: string, idxs: number[]) {
    this.flashing = { tab, idxs: new Set(idxs) }
    this.changed()
    setTimeout(() => {
      this.flashing = { tab: '', idxs: new Set() }
      this.changed()
    }, 2600)
  }
  isNew(tab: string, idx: number): boolean {
    return this.flashing.tab === tab && this.flashing.idxs.has(idx)
  }
}
