import { flushSync } from 'react-dom'
import { isWebKitGTK } from '../webkit'

// Switching tabs is one crossfade, the same for a tab seen before and one
// opened for the first time: the table being left stays on screen until the
// incoming tab's rows are in, then the one blends into the other. A tab seen
// before has its rows held (rowstore.ts) and is ready at once; a new one is
// waited for, briefly. Where there are no View Transitions (an older
// WebKitGTK) or reduced motion is asked for, the switch is immediate and a new
// tab dims a little while it loads.
export const crossfadeOK = () =>
  typeof (document as any).startViewTransition === 'function' &&
  !window.matchMedia('(prefers-reduced-motion: reduce)').matches &&
  !isWebKitGTK

// Counted, because a quick second click starts a new crossfade over the first:
// the first one ending must not take the names away from the second.
let running = 0

// tabCrossfade: the browser keeps a picture of the table, apply() switches the
// tab, and once its rows are ready the picture blends into the new table. Only
// the table takes part (html.vt-tab in style.css names it, for the length of
// the transition only); the rest of the window changes at once.
// countedTab says which tab's row count the table has.
export function tabCrossfade(id: string, countedTab: () => string, apply: () => void) {
  if (!crossfadeOK()) {
    apply()
    return
  }
  const root = document.documentElement
  let applied = false
  let ended = false
  const run = () => {
    if (applied) return
    applied = true
    flushSync(apply)
  }
  const end = () => {
    if (ended) return
    ended = true
    if (--running <= 0) {
      running = 0
      root.classList.remove('vt-tab')
    }
  }
  running++
  root.classList.add('vt-tab')
  try {
    const t = (document as any).startViewTransition(async () => {
      run()
      await tabRowsReady(id, countedTab, 300)
    })
    // A skipped transition rejects its ready promise — expected here (a
    // second click, the guard below), not an error worth the console.
    t.ready.catch(() => {})
    t.finished.catch(() => {}).finally(end)
    // The browser takes its picture of the old table at the next frame and
    // only then calls back. A window that is not being drawn — hidden in the
    // tray — has no next frame, and the switch waited for it: the tab bar
    // showed one tab while the program was on another. So the tab is applied
    // here if the callback has not come, and the transition given up.
    window.setTimeout(() => {
      if (applied) return
      try {
        t.skipTransition()
      } catch {
        /* already over */
      }
      run()
      end()
    }, 150)
  } catch {
    end()
    run()
  }
}

// Resolves when the table shows the tab: its rows, or the message standing in
// for them (empty, nothing matches, loading) once its count is known — or after
// `limit`, so a slow first fetch holds the picture no longer than that.
const tabRowsReady = (id: string, countedTab: () => string, limit: number) =>
  new Promise<void>((resolve) => {
    const until = Date.now() + limit
    const rows = '.tw .grow[data-tab="' + CSS.escape(id) + '"][data-idx]'
    const check = () => {
      const msg = countedTab() === id && document.querySelector('.tw #msg-area')
      if (msg || document.querySelector(rows) || Date.now() > until) resolve()
      else window.setTimeout(check, 16)
    }
    check()
  })
