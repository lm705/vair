import { useMemo, useState } from 'react'
import { useEvent } from './useEvent'
import { useWindowWidth } from './useWindowWidth'

export type Dock = ReturnType<typeof useDock>

// The dock under the table holds the log, the connections, or both side by
// side. Which of them are open; what is in them is Dock.tsx's.
export function useDock() {
  const [logsOpen, setLogsOpen] = useState(false)
  const [connsOpen, setConnsOpen] = useState(false)
  // A window of 700 px or less has no room for the two panes: side by side each
  // was a strip of truncated columns, one above the other each was a few lines
  // tall. There they become tabs, and the pane shown is the one opened last.
  const [pane, setPane] = useState<'logs' | 'conns'>('logs')
  const asTabs = useWindowWidth() <= 700 && logsOpen && connsOpen
  // The buttons in the header: they open a pane, bring it to the front, and
  // close it when it is what is on show.
  const press = (which: 'logs' | 'conns', open: boolean, setOpen: (on: boolean) => void) => {
    if (!open) setOpen(true)
    else if (!asTabs || pane === which) return setOpen(false)
    setPane(which)
  }
  const pressLogs = useEvent(() => press('logs', logsOpen, setLogsOpen))
  const pressConns = useEvent(() => press('conns', connsOpen, setConnsOpen))
  const closeLogs = useEvent(() => setLogsOpen(false))
  const closeConns = useEvent(() => setConnsOpen(false))
  // The same object until one of these changes: Dock.tsx is behind memo.
  return useMemo(
    () => ({ logsOpen, connsOpen, pane, setPane, asTabs, pressLogs, pressConns, closeLogs, closeConns }),
    [logsOpen, connsOpen, pane, asTabs, pressLogs, pressConns, closeLogs, closeConns],
  )
}
