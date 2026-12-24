import { useRef, useState } from 'react'
import { IS_REMOTE } from '../remote'
import { useEvent, useWailsEvent } from './useEvent'

// The tests of a whole tab: which of them run, and the thin bar under the
// header. onProgress is called as results of the active tab arrive, onOver when
// a run that can change the order of the table has ended.
export function useBulkTests(activeTab: () => string, onProgress: () => void, onOver: () => void) {
  const [barPct, setBarPct] = useState(0)
  const [pingRunning, setPingRunning] = useState(false)
  const [exitRunning, setExitRunning] = useState(false)
  const [speedRunning, setSpeedRunning] = useState(false)
  const tab = useRef('') // the tab under test

  const begin = (e: any, set: (on: boolean) => void) => {
    tab.current = e?.data?.tab || ''
    set(true)
    setBarPct(0)
  }
  const progress = (e: any, set: (on: boolean) => void): boolean => {
    const p = e?.data?.payload
    // A web page opened, or back after a gap, in the middle of a test of a whole
    // tab never saw it start; the next progress says that it runs.
    if (IS_REMOTE && p?.done < p?.total) {
      tab.current = e?.data?.tab || ''
      set(true)
    }
    if (!(p?.total > 0) || e?.data?.tab !== activeTab()) return false
    setBarPct(Math.round((p.done / p.total) * 100))
    return true
  }
  const end = (set: (on: boolean) => void) => {
    set(false)
    if (tab.current !== activeTab()) return // another tab's test: its bar was not on show
    setBarPct(100)
    setTimeout(() => setBarPct(0), 400)
  }
  useWailsEvent('bulk_ping_start', (e) => begin(e, setPingRunning))
  useWailsEvent('bulk_ping_progress', (e) => {
    if (progress(e, setPingRunning)) onProgress()
  })
  useWailsEvent('bulk_ping_done', () => {
    end(setPingRunning)
    onOver()
  })
  useWailsEvent('bulk_exit_start', (e) => begin(e, setExitRunning))
  useWailsEvent('bulk_exit_progress', (e) => {
    progress(e, setExitRunning)
  })
  useWailsEvent('bulk_exit_done', () => end(setExitRunning))
  useWailsEvent('bulk_speed_start', (e) => begin(e, setSpeedRunning))
  useWailsEvent('bulk_speed_progress', (e) => {
    if (progress(e, setSpeedRunning)) onProgress()
  })
  useWailsEvent('bulk_speed_done', () => {
    end(setSpeedRunning)
    onOver()
  })

  // tabShown: the bar belongs to the tab under test, and goes with it.
  const tabShown = useEvent((id: string) => {
    if (tab.current !== id) setBarPct(0)
  })
  // reset forgets what was running, when the events that said so may have been
  // missed. A test still running says so with its next progress.
  const reset = useEvent(() => {
    setPingRunning(false)
    setExitRunning(false)
    setSpeedRunning(false)
    setBarPct(0)
  })
  return { barPct, pingRunning, exitRunning, speedRunning, testedTab: tab, tabShown, reset }
}
