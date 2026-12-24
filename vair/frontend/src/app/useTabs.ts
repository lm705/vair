import { useRef, useState } from 'react'
import { TabService } from '../../bindings/vair/internal/services'
import { srcErrText } from '../reasons'
import { tabCrossfade } from './crossfade'
import type { ShowToast, TT } from './types'
import { useAnswers } from './useAnswers'
import { useEvent, useWailsEvent } from './useEvent'

// The tabs, the active one, and whether its rows are being loaded.
//   countedTab  the tab whose row count the table has (see tabCrossfade)
//   dedupChanged  runs when the active tab's deduplication was switched
export function useTabs(tt: TT, showToast: ShowToast, countedTab: () => string, dedupChanged: () => void) {
  const [tabs, setTabs] = useState<any[]>([])
  const [activeTab, setActiveTab] = useState('')
  const [loading, setLoading] = useState<{ op?: string } | null>(null)
  // Per-tab "source unreachable" reason, set from the source_error event and
  // cleared once that tab loads configs again.
  const [srcErr, setSrcErr] = useState<Record<string, string>>({})
  // The active tab as handlers see it: set at the click, not at the next
  // render. An event about the previous tab must not be taken for this one's
  // after the user has clicked.
  const active = useRef('')
  // "<tabId>:<dedup_mode>" of the active tab; flipping the deduplication in the
  // tab's settings changes the visible set on the backend, so the table has to
  // ask again.
  const dedupKey = useRef('')

  const listAnswer = useAnswers(null)
  const refreshTabs = useEvent(() =>
    listAnswer(TabService.List(), (ts) => {
      const list = ts ?? []
      setTabs(list)
      const act = list.find((t) => t.id === active.current)
      if (act) {
        const key = act.id + ':' + (act.dedup_mode || '')
        if (dedupKey.current.startsWith(act.id + ':') && dedupKey.current !== key)
          dedupChanged()
        dedupKey.current = key
      }
    }),
  )
  // show makes a tab the active one in this window; the program knows already.
  const show = useEvent((id: string) => {
    active.current = id
    setActiveTab(id)
  })
  // A tab clicked while the answer was on its way stays.
  const showActive = useEvent(() => {
    const was = active.current
    TabService.Active().then((id) => {
      if (active.current === was) show(id)
    })
  })
  const load = useEvent(() => {
    refreshTabs()
    showActive()
  })
  const switchTab = useEvent((id: string) => {
    active.current = id
    tabCrossfade(id, countedTab, () => {
      setActiveTab(id)
      setLoading(null)
      // The backend answers whether a fetch is in flight for the target tab
      // RIGHT NOW (read under its lock) — the spinner follows that truth, not a
      // possibly-stale cached flag. Asked here, inside the switch: its
      // active_tab echo must not reach the table before the crossfade has
      // taken its picture of the tab being left.
      TabService.Switch(id).then((fetching) => {
        if (fetching && active.current === id) setLoading({})
      })
    })
  })
  // catchUp is for an active tab that is not in the list this window has. As a
  // rule the list is behind: a tab made in another window (the web interface
  // open beside the program) is named active before the list with it is in. So
  // both are asked for, the active tab first, and only a tab the program does
  // not know either is left for another one. Leaving at once moved every window
  // to the first tab, off the one just made.
  const catchUp = useEvent(async () => {
    const id = await TabService.Active()
    const list = (await TabService.List()) ?? []
    setTabs(list)
    if (!list.length || list.some((tb) => tb.id === active.current)) return
    if (list.some((tb) => tb.id === id)) show(id)
    else switchTab(list[0].id)
  })
  // follow takes the program's word for which tab is active. A switch it made
  // itself (a deleted tab, an import) crossfades like a click; the echo of a
  // click's own switch is applied as it comes.
  const follow = useEvent((id: string, also: () => void) => {
    const apply = () => {
      setActiveTab(id)
      // Any spinner is the old tab's. If this one IS loading, the program says
      // so right after this event.
      setLoading(null)
      also()
    }
    const elsewhere = id !== active.current
    active.current = id
    if (elsewhere) tabCrossfade(id, countedTab, apply)
    else apply()
  })
  // created runs just before the switch to the tab that was made.
  const createTab = useEvent(async (created: () => void) => {
    const nt = await TabService.Create()
    // The list, read back rather than assumed: the tab to switch to is the one
    // that was just made, and if the call's answer cannot be read for any
    // reason it is still the last one in the list. Without an id nothing
    // switched, and the click looked like it had done nothing — a new tab
    // appeared in the bar (that arrives on its own event) while the table went
    // on showing the tab being left.
    const list = (await TabService.List()) ?? []
    setTabs(list)
    const id = (nt as any)?.id || list[list.length - 1]?.id
    if (!id) return
    // A tab that has just been made holds nothing, and saying so here is what
    // makes it look made: the counts still describe the tab being left, and
    // until the new ones come back the view falls through to a table with no
    // rows in it — an empty rectangle where the four ways to fill the tab
    // should be.
    created()
    switchTab(id)
  })

  useWailsEvent('loading', (e: any) => {
    if (e?.data?.tab && e.data.tab !== active.current) return
    setLoading({ op: e?.data?.payload?.op })
  })
  // A tab's source could not be fetched → tell the user right away; until this
  // it was only visible inside the tab's settings.
  useWailsEvent('source_error', (e: any) => {
    const p = e?.data?.payload
    const first = (p?.errors || [])[0]
    // Another of the tab's sources did load, and the tab is as full as it can be.
    if (p?.some) {
      showToast(tt('A source did not load, its configurations are kept') + (first ? ' — ' + srcErrText(first, tt) : ''))
      return
    }
    showToast(tt('Source unavailable') + (first ? ' — ' + srcErrText(first, tt) : ''))
    // Remember it per tab: an EMPTY tab whose source is unreachable must say
    // so instead of offering the "add a config" hints (nothing is missing —
    // the source just didn't answer).
    if (p?.tab) setSrcErr((m) => ({ ...m, [p.tab]: first || '' }))
  })
  // sourceLoaded: a tab that has just loaded configs is no longer unreachable
  // (a failed refresh raises source_error again right after).
  const sourceLoaded = useEvent((tab: string) =>
    setSrcErr((m) => {
      if (m[tab] === undefined) return m
      const next = { ...m }
      delete next[tab]
      return next
    }),
  )

  // The active tab as the tab list describes it: how many configurations it
  // holds including hidden ones, and why its source did not load. The table
  // knew the second only from a one-time event, so a window opened afterwards
  // showed an empty tab without a reason.
  const actTab = tabs.find((t: any) => t.id === activeTab)
  const srcErrNow: string | undefined =
    srcErr[activeTab] !== undefined ? srcErr[activeTab] : actTab?.source_error || undefined
  return {
    tabs, setTabs, activeTab, active, actTab, srcErrNow, loading, setLoading,
    refreshTabs, load, show, follow, switchTab, catchUp, createTab, sourceLoaded,
  }
}
