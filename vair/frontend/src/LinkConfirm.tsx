// What a vair:// link wants to add, shown before anything is added.
//
// A link is opened by a web page, a message, a QR code — by someone else. It
// used to be imported the moment it arrived: a page could put its own server
// into the open tab, and if that tab was one AUTO chooses from, the next switch
// could route everything through it. Now the link says what it holds and where
// it would go, and nothing happens until the user agrees.
//
// What it holds is read the way it will be added (app/useImport.ts): links to
// subscriptions and nothing else become sources of the tab; anything else goes
// to the program as text, which says what it finds there.
import { useEffect, useState } from 'react'
import { ConfigService } from '../bindings/vair/internal/services'
import type { PasteContents } from '../bindings/vair/core'
import { t10 } from './i18n'
import { protoLabel } from './format'
import { subURLsIn } from './paste'
import CloseX from './closex'

export default function LinkConfirm({
  payload,
  lang,
  tabName,
  onAdd,
  onCancel,
}: {
  payload: string
  lang: string
  tabName: string
  onAdd: () => void
  onCancel: () => void
}) {
  const tt = (en: string) => t10(lang, en)
  const subs = subURLsIn(payload)
  const [found, setFound] = useState<PasteContents | null>(null)
  useEffect(() => {
    setFound(null)
    if (subURLsIn(payload).length > 0) return
    let gone = false
    ConfigService.ReadPaste(payload).then((c) => {
      if (!gone) setFound(c)
    })
    return () => {
      gone = true
    }
  }, [payload])
  const nothing = !!found && found.configs === 0
  return (
    <div className="modal-overlay" onClick={(e) => e.target === e.currentTarget && onCancel()}>
      <div className="modal-box link-confirm">
        <div className="modal-head">
          <div className="modal-title">{tt('Add from a link?')}</div>
          <CloseX onClick={onCancel} title={tt('Cancel')} />
        </div>
        <div className="set-note link-confirm-what">
          {subs.length > 0 ? (
            <>
              <div>{tt('A subscription — its configurations will be loaded from:')}</div>
              {subs.map((u) => (
                <div key={u} className="link-confirm-url">
                  {u}
                </div>
              ))}
            </>
          ) : !found ? (
            <div>{tt('Loading…')}</div>
          ) : nothing ? (
            <div>{tt('Link has no config or subscription')}</div>
          ) : (
            <>
              <div>
                {tt('Configurations:')} {found.configs}
              </div>
              {(found.names || []).map((n, i) => (
                <div key={i} className="link-confirm-url">
                  {protoLabel(n.protocol)} · {n.name}
                </div>
              ))}
              {found.configs > (found.names || []).length && <div>…</div>}
            </>
          )}
          {!nothing && (
            <div className="link-confirm-where">
              {tt('They will be added to:')} <b>{tabName}</b>
            </div>
          )}
        </div>
        {/* Not a modal-hint: those go away with the descriptions, and this one must not. */}
        <div className="link-confirm-warn">
          {tt('A configuration decides which server your traffic goes through. Add links only from sources you trust: a server you do not know can read and change unencrypted traffic and sees every site you visit.')}
        </div>
        <div className="modal-btns">
          <button className="btn ghost" onClick={onCancel}>
            {tt('Cancel')}
          </button>
          <button className="btn primary" disabled={subs.length === 0 && !found?.configs} onClick={onAdd}>
            {tt('Add')}
          </button>
        </div>
      </div>
    </div>
  )
}
