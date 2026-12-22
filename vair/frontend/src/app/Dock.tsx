import { memo, useState } from 'react'
import ConnectionsPanel from '../ConnectionsPanel'
import LogPanel from './LogPanel'
import type { TT } from './types'
import type { Dock as DockState } from './useDock'
import { useLogs } from './useLogs'

type Props = {
  dock: DockState
  mode: string // of the connection
  verbose: boolean
  noSystemProxy: boolean
  tt: TT
}

// The dock under the table: the log and the connections. Either or both: two
// open at once sit side by side, with a divider to drag. One height for the
// dock, and the log's share of its width when both are open (remembered across
// starts). Behind memo: the log can hold two thousand lines, and only its own
// changes draw them again.
function Dock({ dock, mode, verbose, noSystemProxy, tt }: Props) {
  const { logsOpen, connsOpen, pane, setPane, asTabs, closeLogs, closeConns } = dock
  const logs = useLogs(logsOpen)
  const [dockH, setDockH] = useState(() => Math.max(120, Math.round(window.innerHeight * 0.3)))
  const [dockSplit, setDockSplit] = useState(() => {
    try {
      const v = parseFloat(localStorage.getItem('dock.split') || '')
      if (v >= 0.2 && v <= 0.8) return v
    } catch {
      /* no storage: half and half */
    }
    return 0.5
  })
  if (!logsOpen && !connsOpen) return null
  return (
    <div id="dock" style={{ height: dockH }}>
      <div
        className="log-resize"
        id="log-resize"
        title="Drag to resize"
        onMouseDown={(e) => {
          e.preventDefault()
          const startY = e.clientY
          const startH = dockH
          const move = (ev: MouseEvent) => {
            const h = startH + (startY - ev.clientY)
            setDockH(Math.min(Math.max(120, h), window.innerHeight - 200))
          }
          const up = () => {
            document.removeEventListener('mousemove', move)
            document.removeEventListener('mouseup', up)
          }
          document.addEventListener('mousemove', move)
          document.addEventListener('mouseup', up)
        }}
      />
      {asTabs && (
        <div className="seg-group dock-tabs" role="tablist">
          <button
            type="button"
            role="tab"
            aria-selected={pane === 'logs'}
            className={'seg-btn' + (pane === 'logs' ? ' active' : '')}
            onClick={() => setPane('logs')}
          >
            Logs
          </button>
          <button
            type="button"
            role="tab"
            aria-selected={pane === 'conns'}
            className={'seg-btn' + (pane === 'conns' ? ' active' : '')}
            onClick={() => setPane('conns')}
          >
            Connections
          </button>
        </div>
      )}
      {logsOpen && (!asTabs || pane === 'logs') && (
        <LogPanel
          logs={logs}
          onClose={closeLogs}
          style={connsOpen && !asTabs ? { flex: '0 0 calc(' + dockSplit * 100 + '% - 3px)' } : undefined}
          tt={tt}
        />
      )}
      {logsOpen && connsOpen && !asTabs && (
        <div
          className="dock-split"
          title="Drag to resize"
          onMouseDown={(e) => {
            e.preventDefault()
            const dock = (e.currentTarget.parentElement as HTMLElement).getBoundingClientRect()
            let last = dockSplit
            const move = (ev: MouseEvent) => {
              last = Math.min(0.8, Math.max(0.2, (ev.clientX - dock.left) / dock.width))
              setDockSplit(last)
            }
            const up = () => {
              document.removeEventListener('mousemove', move)
              document.removeEventListener('mouseup', up)
              try {
                localStorage.setItem('dock.split', String(last))
              } catch {
                /* remembered until the window closes */
              }
            }
            document.addEventListener('mousemove', move)
            document.addEventListener('mouseup', up)
          }}
        />
      )}
      {connsOpen && (!asTabs || pane === 'conns') && (
        <ConnectionsPanel
          onClose={closeConns}
          mode={mode}
          verbose={verbose}
          noSystemProxy={noSystemProxy}
        />
      )}
    </div>
  )
}

export default memo(Dock)
