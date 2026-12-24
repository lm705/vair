import { useEffect, useMemo, useRef, useState } from 'react'
import { ConfigService } from '../../bindings/vair/internal/services'
import type { Sort, View } from './types'
import { useAnswers } from './useAnswers'
import { useEvent } from './useEvent'

// What the table shows of the active tab: the sort, the filter, the types, and
// the figures that go with them. reload() asks for all of it again. counted
// hears of a tab once its row count is in.
export function useView(tab: string, counted: (tab: string) => void) {
  const [total, setTotal] = useState(0) // rows in view
  const [tabTotal, setTabTotal] = useState(0) // rows in the tab
  const [stats, setStats] = useState<any>(null)
  const [reloadKey, setReloadKey] = useState(0)
  const [sort, setSort] = useState<Sort>('idx')
  const [filter, setFilter] = useState('')

  // What is typed into the filter box; the table follows it (filter) a quarter
  // of a second after the last key. Every key used to ask the backend for a
  // new count, statistics and window, each a pass over the whole tab: on a tab
  // of 100 000 configurations about a third of a second per letter, queued.
  // Cleared at once — emptying the box should not feel slow.
  const [filterText, setFilterText] = useState('')
  useEffect(() => {
    if (filterText === filter) return
    if (filterText === '') {
      setFilter('')
      return
    }
    const t = window.setTimeout(() => setFilter(filterText), 250)
    return () => window.clearTimeout(t)
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [filterText])
  const [protos, setProtos] = useState<string[]>([])

  const view: View = useMemo(() => ({ tab, sort, filter, protos }), [tab, sort, filter, protos])
  const reload = useEvent(() => setReloadKey((k) => k + 1))
  const clearFilter = useEvent(() => {
    setFilterText('')
    setFilter('')
    setProtos([])
  })

  const count = useAnswers(view)
  const tabCount = useAnswers(view)
  const figures = useAnswers(view)
  useEffect(() => {
    if (!tab) return
    count(ConfigService.Count(tab, filter, protos), (n) => {
      setTotal(n)
      counted(tab)
    })
    tabCount(ConfigService.Count(tab, '', []), setTabTotal)
    figures(ConfigService.Stats(tab, filter, protos), setStats)
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [view, reloadKey])

  // Live header counters during a test: refetch Stats on a 1s debounce so
  // ping ok / failed / best climb as results arrive. Stats is a full scan of
  // the tab (with filter), so on 100k+ tabs anything more frequent burns CPU.
  const timer = useRef(0)
  const statsNow = useEvent(() => {
    timer.current = 0
    figures(ConfigService.Stats(tab, filter, protos), setStats)
  })
  const statsSoon = useEvent(() => {
    if (!timer.current) timer.current = window.setTimeout(statsNow, 1000)
  })
  return {
    view, reloadKey, reload, total, setTotal, tabTotal, setTabTotal, stats, setStats, statsSoon,
    sort, setSort, filter, filterText, setFilterText, protos, setProtos, clearFilter,
  }
}
