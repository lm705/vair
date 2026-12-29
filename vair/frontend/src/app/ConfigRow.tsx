import { memo, useState } from 'react'
import type { MouseEvent, PointerEvent } from 'react'
import { ConfigService, ConnService } from '../../bindings/vair/internal/services'
import { flagEmoji } from '../exitcheck'
import { fmtSpeed, protoLabel, shortReason, stabTitle } from '../format'
import type { HeldRow } from './rowstore'
import type { TT } from './types'
import type { Cols } from './useColumns'

// What a row can ask of the table. One object for all rows, the same from
// render to render.
export type RowActions = {
  click: (r: HeldRow, e: MouseEvent) => void
  hold: (r: HeldRow, e: PointerEvent) => void // the start of a long press
  holdProps: Record<string, (e: PointerEvent) => void>
  menu: (r: HeldRow, x: number, y: number) => void
  connect: (r: HeldRow) => void
  history: (r: HeldRow) => void
  test: (r: HeldRow, what: 'PingOne' | 'SpeedOne' | 'ExitOne') => void
  copy: (r: HeldRow) => void
  drag: (r: HeldRow, e: PointerEvent) => void
  rename: (name: string | null) => void // null gives the rename up
}

// Whether the row can be dragged elsewhere, and why not: '' for a tab whose
// rows have no order of their own.
export type Grip = '' | 'on' | 'sorted' | 'busy'

type Props = {
  r: HeldRow | undefined // undefined: not loaded yet
  pos: number // the position in the view, from 0
  height: number
  cols: Cols
  act: RowActions
  tt: TT
  mode: 'proxy' | 'tun' // what CONNECT starts
  onConnect: (idx: number, raw: string) => void
  selected: boolean
  stale: boolean // see RowStore.stale: drawn, not to be acted on
  isNew: boolean
  last: boolean // the configuration that last connected
  exit: boolean // the permanent exit
  lit: '' | 'proxy' | 'tun' // part of the session, in this mode
  on: '' | 'on' | 'hop' // it can be disconnected here; a hop of a chain, elsewhere
  moving: boolean
  drop: '' | 'before' | 'after'
  kbd: boolean // the keyboard is on it
  renaming: boolean
  copied: boolean
  grip: Grip
}

// restOn calls what the pointer has come to rest on, one thing at a time: passing
// over a button on the way to another is nothing.
let resting = 0
function restOn(then: (() => void) | null) {
  clearTimeout(resting)
  if (then) resting = window.setTimeout(then, 100)
}

type Pill = { cls: string; text: string; title?: string }

function pingPill(r: HeldRow): Pill {
  if (r.ping_st === 'testing_ping') return { cls: 'pill tp', text: 'pinging…' }
  if (r.ping_st === 'ok') return { cls: r.ping < 150 ? 'pill ok-fast' : 'pill ok-ping', text: r.ping + 'ms' }
  if (r.ping_st === 'failed') return { cls: 'pill failed', text: r.ping_err || 'timeout' }
  return { cls: 'pill pending', text: '—' }
}

function speedPill(r: HeldRow, tt: TT): Pill {
  // The chip is one width, and these are the readings it has to hold: ten
  // characters at most, so a fast link loses a decimal rather than the chip
  // growing a column for everyone.
  if (r.speed_st === 'testing_speed')
    return { cls: 'pill ts', text: r.speed_live > 0 ? fmtSpeed(r.speed_live) : 'connecting…' }
  if (r.speed_st === 'ok') return { cls: 'pill ok-speed', text: fmtSpeed(r.speed) }
  if (r.speed_st === 'failed') return { cls: 'pill failed', text: r.speed_err || 'failed' }
  if (r.speed_st === 'skipped') {
    // Skipped after a good ping: the configuration works, the test file's
    // server answered with an HTTP error (rate limit, outage).
    if (r.ping_st === 'ok' && r.speed_err)
      return {
        cls: 'pill skipped',
        text: r.speed_err,
        title: tt('The test file answered with this error, so no speed was measured. The configuration itself works.'),
      }
    return { cls: 'pill skipped', text: '—' }
  }
  return { cls: 'pill pending', text: '—' }
}

// The box a name is edited in. It keeps the text itself, so typing draws
// nothing else.
function RenameBox({ name, done }: { name: string; done: (name: string | null) => void }) {
  const [text, setText] = useState(name)
  return (
    <input
      className="finput"
      style={{ height: 20, flex: 1, minWidth: 0 }}
      value={text}
      autoFocus
      onClick={(e) => e.stopPropagation()}
      onChange={(e) => setText(e.target.value)}
      onBlur={() => done(text)}
      onKeyDown={(e) => {
        if (e.key === 'Enter') done(text)
        if (e.key === 'Escape') done(null)
      }}
    />
  )
}

// One row of the table. Behind memo: a result landing on one configuration, a
// click, a scroll — each draws the rows it changes and no others.
function ConfigRow(p: Props) {
  const { r, pos, height, cols, act, tt, stale } = p
  if (!r)
    return (
      <div className="grow" style={{ height }} role="row">
        {cols.shown.map((c) =>
          c === 'ci' ? (
            <div key="ci" className="gc ci">
              {pos + 1}
            </div>
          ) : (
            <div key={c} className={'gc ' + c} />
          ),
        )}
      </div>
    )

  const ping = pingPill(r)
  const speed = speedPill(r, tt)
  const net = (r.net || 'tcp').toLowerCase().replace(/[^a-z]/g, '')
  const hostport = (r.host || '') + (r.port ? ':' + r.port : '')
  const colAt = cols.at
  const showCol = (c: string) => c in colAt
  // The action buttons act on their own; a press over them is not one on the row.
  const onButtons = (e: MouseEvent) => !!(e.target as HTMLElement).closest('.act-cell')
  const cls = [
    'grow',
    p.selected && 'selected',
    p.isNew && 'row-new',
    stale && 'row-stale',
    p.lit && (p.lit === 'tun' ? 'row-ct' : 'row-cp'),
    p.moving && 'row-moving',
    p.drop && 'drop-' + p.drop,
    p.kbd && 'kbd-cur',
  ]
    .filter(Boolean)
    .join(' ')

  return (
    <div
      role="row"
      id={'grow-' + pos}
      aria-selected={p.selected}
      data-idx={r.index}
      data-tab={r._tab}
      data-fav={r.fav ? '1' : '0'}
      className={cls}
      style={{ height }}
      onClick={(e) => {
        if (!stale && !onButtons(e)) act.click(r, e)
      }}
      onPointerDown={(e) => {
        if (!stale && !onButtons(e)) act.hold(r, e)
      }}
      {...act.holdProps}
      onDoubleClick={(e) => {
        if (stale || onButtons(e)) return
        e.preventDefault()
        act.connect(r)
      }}
      onContextMenu={(e) => {
        e.preventDefault()
        if (!stale) act.menu(r, e.clientX, e.clientY)
      }}
    >
      {showCol('ci') && (
        <div className="gc ci" style={colAt.ci}>
          {pos + 1}
        </div>
      )}
      {showCol('cpr') && (
        <div className="gc cpr" style={colAt.cpr}>
          <span className={'pb ' + (r.proto || '')} title={r.proto}>
            {protoLabel(r.proto || '?')}
          </span>
        </div>
      )}
      <div className="gc cn" style={colAt.cn}>
        <div className="nc">
          <div className="nm-row">
            <span
              className={'fav' + (r.fav ? ' on' : '')}
              title="Favorite"
              onClick={(e) => {
                e.stopPropagation()
                if (stale) return
                ConfigService.ToggleFavorite(r.index, r.raw)
              }}
            >
              {r.fav ? '★' : '☆'}
            </span>
            {p.renaming ? (
              <RenameBox name={r.name} done={act.rename} />
            ) : (
              <span className="nm" title={r.name}>
                {r.name}
              </span>
            )}
            {p.last && (
              <span className="last-badge" title="Last connected config">
                last
              </span>
            )}
            {p.exit && (
              <span className="last-badge" title="Permanent exit: every connection ends at this server">
                exit
              </span>
            )}
          </div>
        </div>
      </div>
      {showCol('ch') && (
        <div className="gc ch" style={colAt.ch}>
          <span className="nh" title={hostport}>
            {hostport}
          </span>
        </div>
      )}
      {showCol('ct') && (
        <div className="gc ct" style={colAt.ct}>
          <span className={'nb ' + net}>{r.net || 'tcp'}</span>
        </div>
      )}
      {showCol('cs') && (
        <div className="gc cs" style={colAt.cs}>
          <span className={'sb ' + (r.sec || 'none')} title={r.sec || 'none'}>
            {r.sec || 'none'}
          </span>
        </div>
      )}
      {showCol('cp2') && (
        <div className="gc cp2" style={colAt.cp2}>
          <div className="vc">
            <span className={ping.cls} title={ping.text}>
              {ping.text}
            </span>
          </div>
        </div>
      )}
      {/* Given up on a narrow screen, like the descriptive columns. */}
      {showCol('cst') && (
        <div className="gc cst" style={colAt.cst}>
          <div className="vc">
            {r.stab ? (
              // The cell is the way into the full record: it already shows the
              // summary, so the detail belongs behind it rather than behind a
              // menu item nobody would look for.
              <span
                className={
                  'stab-pct clickable' + (r.stab.percent >= 0 && r.stab.percent < 80 ? ' poor' : '')
                }
                title={stabTitle(tt, r.stab)}
                onClick={(e) => {
                  e.stopPropagation()
                  if (!stale) act.history(r)
                }}
              >
                {r.stab.percent >= 0 ? r.stab.percent + '%' : '—'}
              </span>
            ) : null}
          </div>
        </div>
      )}
      {showCol('csp') && (
        <div className="gc csp" style={colAt.csp}>
          <div className="vc">
            <span className={speed.cls} title={speed.title || speed.text}>
              {speed.text}
            </span>
          </div>
        </div>
      )}
      {/* The address the configuration leaves from, as the check IP service
          saw it through the configuration's own engine (the IP button). */}
      {showCol('cip') && (
        <div className="gc cip" style={colAt.cip}>
          <div className="vc">
            {r.exit_st === 'testing_exit' ? (
              <span className="pill tp">checking…</span>
            ) : r.exit_st === 'ok' && r.exit_ip ? (
              <span
                className="exit-ip"
                title={[[r.exit_city, r.exit_country].filter(Boolean).join(', '), r.exit_isp, r.exit_ip].filter(Boolean).join(' · ')}
              >
                {(flagEmoji(r.exit_cc || '') || r.exit_cc || '') + ' ' + r.exit_ip}
              </span>
            ) : r.exit_st === 'failed' ? (
              // The last part of the message on the chip, all of it in the title.
              <span className="pill failed" title={r.exit_err || 'failed'}>
                {shortReason(r.exit_err) || 'failed'}
              </span>
            ) : (
              <span className="pill pending">—</span>
            )}
          </div>
        </div>
      )}
      <div className="gc ca" style={colAt.ca}>
        <div className="act-cell">
          {p.on === 'hop' && (
            <span className="chain-hop-tag" title={tt('chain hop')}>
              ⛓
            </span>
          )}
          <div className="bgroup">
            {p.on === 'hop' ? null : p.on === 'on' ? (
              <button className="btn sm-disc" title="Disconnect" onClick={() => ConnService.Disconnect()}>
                <span className="lbl-full">disconnect</span>
                <span className="lbl-short">disc</span>
              </button>
            ) : (
              <button
                className="btn sm ghost"
                title={p.mode === 'tun' ? 'TUN mode (all traffic)' : 'System Proxy (HTTP/SOCKS)'}
                disabled={stale}
                onPointerEnter={() => restOn(() => ConnService.Prepare(r.index, r.raw, p.mode))}
                onPointerLeave={() => restOn(null)}
                onClick={() => p.onConnect(r.index, r.raw)}
              >
                <span className="lbl-full">connect</span>
                <span className="lbl-short">conn</span>
              </button>
            )}
            {/* Every action carries both a word and a compact form; the phone
            media query swaps which one is displayed. Doing it in CSS rather
            than JS keeps the labels correct during a resize with no
            re-render and no width tracking. The stopwatch/bolt use U+FE0E so
            they render as monochrome glyphs instead of colour emoji. */}
            {/* Not on a row drawn before the data changed: its index may name
            another configuration now. Only the selection click had this
            guard; the buttons, double-click, the star and the menu acted
            on whatever the index pointed at. */}
            <button className="btn sm ghost act-ip" title="Exit IP: the address this configuration leaves from" disabled={stale} onClick={() => act.test(r, 'ExitOne')}>
              <span className="lbl-full">ip</span>
              <span className="lbl-short">IP</span>
            </button>
            <button className="btn sm ghost act-ping" title="Ping" disabled={stale} onClick={() => act.test(r, 'PingOne')}>
              <span className="lbl-full">ping</span>
              <span className="lbl-short">⏱︎</span>
            </button>
            <button className="btn sm ghost act-speed" title="Speed" disabled={stale} onClick={() => act.test(r, 'SpeedOne')}>
              <span className="lbl-full">speed</span>
              <span className="lbl-short">⚡︎</span>
            </button>
          </div>
          <button
            className={'cpb' + (p.copied ? ' done' : '')}
            title="Copy URL"
            onClick={() => act.copy(r)}
          >
            {/* Drawn rather than typed: the ⎘ glyph came from a fallback font
            and sat above the middle of the row. */}
            {p.copied ? (
              <svg className="cpb-ico" viewBox="0 0 16 16" aria-hidden="true">
                <path d="M3.5 8.5l3 3 6-7" />
              </svg>
            ) : (
              <svg className="cpb-ico" viewBox="0 0 16 16" aria-hidden="true">
                <rect x="5.5" y="5.5" width="8" height="8" rx="1.5" />
                <path d="M10.5 3.5V3A1.5 1.5 0 0 0 9 1.5H4A1.5 1.5 0 0 0 2.5 3v5A1.5 1.5 0 0 0 4 9.5h.5" />
              </svg>
            )}
          </button>
          {/* The grip, last in the row. Its room is kept in every tab that can
          be reordered, sorted or not, so the buttons do not shift when a
          column sort is switched on; while moving is not possible it is
          shown off and says why. Sources has none. */}
          {p.grip && (
            <span
              className={'row-grip' + (p.grip === 'on' && !stale ? '' : ' off')}
              title={
                p.grip === 'on'
                  ? tt('Drag to move')
                  : p.grip === 'sorted'
                    ? tt('To move rows, turn the column sort off')
                    : tt('Rows cannot be moved while the tab is loading')
              }
              onPointerDown={(e) => {
                e.stopPropagation()
                if (p.grip === 'on' && !stale) act.drag(r, e)
              }}
              onClick={(e) => e.stopPropagation()}
              onDoubleClick={(e) => e.stopPropagation()}
            />
          )}
        </div>
      </div>
    </div>
  )
}

export default memo(ConfigRow)
