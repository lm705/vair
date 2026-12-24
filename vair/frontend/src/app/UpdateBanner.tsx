import { useEffect, useState } from 'react'
import { UpdateService } from '../../bindings/vair/internal/services'
import type { TT } from './types'
import { useWailsEvent } from './useEvent'

// The "new version" banner. The check runs in the program, once per start and
// through the first session's tunnel (core afterSessionUp) — no longer from
// every window and web page the interface opens in, three seconds after it
// opened, from the real address before any tunnel. A window that opens after the
// check asks what it found; one open already hears it.
export default function UpdateBanner({ onUpdate, tt }: { onUpdate: () => void; tt: TT }) {
  const [found, setFound] = useState<{ latest: string; notes?: string } | null>(null)
  const take = (j: any) => {
    if (j?.notify) setFound({ latest: j.latest, notes: j.notes })
  }
  useWailsEvent('update_available', (e: any) => take(e?.data?.payload))
  useEffect(() => {
    UpdateService.Pending()
      .then(take)
      .catch(() => {})
  }, [])
  if (!found) return null
  return (
    <div className="upd-banner" id="upd-banner">
      <span className="upd-banner-txt">
        {tt('New version available')}: <b>{found.latest}</b>
        {found.notes ? ' — ' + found.notes : ''}
      </span>
      <span className="upd-banner-btns">
        <button
          className="btn sm"
          onClick={() => {
            setFound(null)
            onUpdate()
          }}
        >
          {tt('Update')}
        </button>
        <button
          className="btn ghost sm"
          onClick={() => {
            UpdateService.Dismiss(found.latest)
            setFound(null)
          }}
        >
          {tt("Don't show again")}
        </button>
        <button className="btn ghost sm" title={tt('Close')} onClick={() => setFound(null)}>
          ✕
        </button>
      </span>
    </div>
  )
}
