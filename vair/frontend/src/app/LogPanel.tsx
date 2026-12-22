import { memo, useEffect, useRef } from 'react'
import type { CSSProperties } from 'react'
import Check from '../Check'
import { fmtLogTime } from '../logline'
import Select from '../Select'
import type { TT } from './types'
import type { Logs } from './useLogs'

// A line never changes, and there can be two thousand: behind memo, new ones
// are the only ones drawn.
const Line = memo(({ l }: { l: any }) => (
  <span className={'log-line lvl-' + (l.lvl || 'raw')}>
    <span className="lt">{fmtLogTime(l.t)}</span>
    <span className={'ls src-' + (l.src || '')}>{l.src === 'singbox' ? 'sing-box' : l.src}</span>
    {l.msg}
    {'\n'}
  </span>
))

// The log, as a pane of the dock.
export default function LogPanel({ logs, onClose, style, tt }: { logs: Logs; onClose: () => void; style?: CSSProperties; tt: TT }) {
  const viewRef = useRef<HTMLDivElement>(null)
  useEffect(() => {
    if (logs.auto && viewRef.current) viewRef.current.scrollTop = viewRef.current.scrollHeight
  }, [logs.lines, logs.impLines, logs.auto])
  return (
    <div id="log-panel" className="dock-pane" style={style}>
      <div className="log-head">
        <span className="log-title" id="log-title">
          Logs
        </span>
        <Select className="log-sel" id="log-src" value={logs.src} onChange={(e) => logs.setSrc(e.target.value)}>
          <option value="">all</option>
          <option value="xray">xray</option>
          <option value="singbox">sing-box</option>
          <option value="vair">vair</option>
          <option value="test">test</option>
        </Select>
        <Select className="log-sel" id="log-lvl" value={logs.lvl} onChange={(e) => logs.setLvl(e.target.value)}>
          <option value="">all</option>
          <option value="important">important</option>
          <option value="info">info+</option>
          <option value="warn">warn+</option>
          <option value="error">error</option>
        </Select>
        <input
          className="log-find"
          id="log-find"
          placeholder="search…"
          title="Filter the lines by text (case-insensitive). Applies to copy too."
          value={logs.find}
          onChange={(e) => logs.setFind(e.target.value)}
          spellCheck={false}
        />
        {logs.find && (
          <span className="log-find-n">
            {logs.shown.length}/{logs.base.length}
          </span>
        )}
        <Check
          className="log-auto"
          checked={logs.auto}
          onChange={logs.setAutoScroll}
          label={<span id="log-auto-lbl">auto-scroll</span>}
        />
        {logs.heldN > 0 && (
          <button className="btn ghost log-held" onClick={logs.releaseHeld} title={tt('Show the lines that arrived while the view was held')}>
            +{logs.heldN}
          </button>
        )}
        {/* Copy, clear and close keep together at the right, and go
            onto a second line together when the pane is narrow. */}
        <div className="dock-tools">
          <div className="bgroup">
            <button className="btn ghost" id="log-copy" onClick={logs.copy}>
              {logs.copied ? 'copied' : 'copy'}
            </button>
            <button className="btn ghost" id="log-clear" onClick={logs.clear}>
              clear
            </button>
          </div>
          <button className="btn ghost xbtn" id="log-close" title={tt('Close')} aria-label={tt('Close')} onClick={onClose}>
            ✕
          </button>
        </div>
      </div>
      <div className="log-view" id="log-view" ref={viewRef}>
        {logs.shown.map((l) => (
          <Line key={l._id} l={l} />
        ))}
        {logs.base.length === 0 && <span className="log-empty">— no log lines yet —</span>}
      </div>
    </div>
  )
}
