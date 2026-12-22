import { useEffect, useState } from 'react'
import { TabService } from '../../bindings/vair/internal/services'
import { fmtBytes } from '../format'
import { srcErrText } from '../reasons'
import type { TT } from './types'
import { useAnswers } from './useAnswers'
import { useEvent, useWailsEvent } from './useEvent'

const two = (n: number) => (n < 10 ? '0' : '') + n
const day = (d: Date) => two(d.getDate()) + '.' + two(d.getMonth() + 1) + '.' + d.getFullYear()

function nameOf(sub: any, tt: TT): string {
  if (sub.title) return sub.title
  try {
    return new URL(sub.url).hostname
  } catch {
    return tt('Subscription')
  }
}

// What the tab's subscriptions say of themselves, over the table: the traffic
// used and the day they end. The tab list does not carry it, so the whole tab is
// asked for when it is shown or something changed in it.
export default function SubBar({ tab, reloadKey, tt }: { tab: string; reloadKey: number; tt: TT }) {
  const [subs, setSubs] = useState<any[]>([])
  const answer = useAnswers(tab)
  const refresh = useEvent(() => {
    if (!tab) return
    answer(TabService.Detail(tab), (t: any) =>
      setSubs(((t?.subs || []) as any[]).filter((s) => s.title || s.total > 0 || s.expire > 0)),
    )
  })
  useEffect(() => {
    refresh()
  }, [tab, reloadKey, refresh])
  useWailsEvent('tabs_update', refresh)
  if (!subs.length) return null
  return (
    <div id="sub-bar">
      {subs.map((sub, i) => {
        const used = (sub.upload || 0) + (sub.download || 0)
        const pct = sub.total > 0 ? Math.min(100, Math.round((used / sub.total) * 100)) : 0
        const left = sub.expire > 0 ? Math.ceil((sub.expire * 1000 - Date.now()) / 86400000) : 0 // days
        const end = sub.expire > 0 ? day(new Date(sub.expire * 1000)) : ''
        // The source did not load this time: what it said the last time it
        // did stays on show, dimmed, with the reason on hover.
        return (
          <span
            key={i}
            className={'sb-item' + (sub.error ? ' sb-stale' : '')}
            title={sub.error ? tt('The last refresh failed; shown as of the one before') + ' — ' + srcErrText(sub.error, tt) : undefined}
          >
            <span className="sb-title">{nameOf(sub, tt)}</span>
            {sub.total > 0 && (
              <>
                <span style={{ opacity: 0.4 }}>·</span>
                <span>
                  {fmtBytes(used)} / {fmtBytes(sub.total)}
                </span>
                <span className="sb-bar">
                  <span className="sb-fill" style={{ width: pct + '%' }} />
                </span>
              </>
            )}
            {end && (
              <>
                <span style={{ opacity: 0.4 }}>·</span>
                {/* Past its date it says so: it read "(-3 days)". */}
                <span className={left <= 7 ? 'sb-warn' : undefined}>
                  {left > 0 ? tt('until') + ' ' + end + ' (' + left + ' ' + tt('days') + ')' : tt('expired') + ' ' + end}
                </span>
              </>
            )}
          </span>
        )
      })}
    </div>
  )
}
