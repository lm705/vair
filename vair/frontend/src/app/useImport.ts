import { useEffect, useRef, useState } from 'react'
import { ClipboardService, ConfigService, QRService, SettingsService, TabService } from '../../bindings/vair/internal/services'
import { callError } from '../callerr'
import { NOTHING_TO_PASTE, pasteworthy, subURLsHadExtra, subURLsIn } from '../paste'
import { IS_REMOTE } from '../remote'
import { STANDALONE_AUTO, type ShowToast, type TT } from './types'
import { useEvent, useWailsEvent } from './useEvent'

const PASTE_CHUNK = 40 * 1024 * 1024

// Everything that brings configurations in as text: a paste, a QR code, a
// vair:// link.
//   activeTab  the tab it goes to
//   showTab    shows another one, when a new tab had to be made
//   pasted     runs when configurations have been added
export function useImport(
  tt: TT,
  showToast: ShowToast,
  activeTab: () => string,
  showTab: (id: string) => void,
  pasted: () => void,
) {
  const suppressDelta = useRef(false) // one reload_delta toast is skipped after adding a source
  // A vair:// link waiting for the user's yes (see LinkConfirm).
  const [linkPending, setLinkPending] = useState<string | null>(null)

  // addSubsToTabSource appends one or more subscription URLs to a tab's
  // persistent sources (the server re-fetches each), sequentially, and reports a
  // combined toast.
  const addSubsToTabSource = async (tabId: string, urls: string[]) => {
    if (urls.length === 0) return
    // The adds trigger re-fetches whose "+N" delta toasts would stack on ours.
    suppressDelta.current = true
    setTimeout(() => (suppressDelta.current = false), 8000)
    let added = 0
    for (const u of urls) {
      try {
        if (await TabService.AddSourceURL(tabId, u)) added++
      } catch {
        /* keep going — one bad link shouldn't abort the rest */
      }
    }
    if (urls.length === 1) {
      showToast(added ? tt('Subscription added to tab sources') : tt('Subscription already in tab sources'))
    } else {
      showToast(`${tt('Sources added')}: ${added} / ${urls.length}`)
    }
  }
  // pasteConfigs streams the raw text to Go in ≤40MB line-aligned chunks (Wails
  // caps a binding call at 64MB). BeginPaste is told the tab this window shows
  // (the program may not have heard of the click on it yet) and names the one
  // the rows go to: on Sources that is a tab of the user's. EndPaste does ONE
  // SQLite write for the whole paste. Answers how many configurations went in.
  const pasteConfigs = async (tab: string, text: string) => {
    const tabId = await ConfigService.BeginPaste(tab)
    let added = 0
    try {
      let start = 0
      while (start < text.length) {
        let end = Math.min(start + PASTE_CHUNK, text.length)
        if (end < text.length) {
          const nl = text.lastIndexOf('\n', end)
          if (nl > start) end = nl + 1 // don't split a config line
        }
        added += await ConfigService.PasteChunk(tabId, text.slice(start, end))
        start = end
      }
    } finally {
      await ConfigService.EndPaste(tabId)
    }
    return added
  }
  // importPayload routes a paste / QR / deep-link payload: a subscription URL
  // becomes a tab source; configs are pasted (a new tab is created on Sources).
  const importPayload = useEvent((text: string, toastAdded?: string) => {
    const trimmed = (text || '').trim()
    if (!trimmed) return
    // One OR MANY bare links → tab sources; anything else is config text.
    const subs = subURLsIn(trimmed)
    const isSub = subs.length > 0
    const run = (tabId: string) => {
      if (isSub) {
        addSubsToTabSource(tabId, subs)
        if (subURLsHadExtra(trimmed))
          showToast(tt('Added the links; anything written after them on the line was ignored.'))
        return
      }
      pasteConfigs(tabId, text).then(
        (n) => {
          pasted()
          // Text that only looked like configurations: said, not passed over.
          if (n === 0) showToast(tt('No configurations found in the text'))
          else if (toastAdded) showToast(toastAdded)
        },
        (e) => showToast(tt('Not added') + ': ' + callError(e)),
      )
    }
    if (isSub && activeTab() === 'main') {
      // Subscriptions can't live on Sources — create a user tab first.
      TabService.Create().then((nt) => {
        TabService.Switch(nt.id)
        showTab(nt.id)
        run(nt.id)
      })
      return
    }
    run(activeTab())
  })
  const pasteFromClipboard = useEvent(() => {
    // From another device the clipboard to read is that device's, not the
    // computer's: the native read below returned whatever was copied on the PC.
    // A browser offers its own only on HTTPS, so over plain HTTP the paste key
    // (handled by the document's paste listener) is the way in.
    if (IS_REMOTE) {
      const read = navigator.clipboard?.readText?.()
      if (!read) {
        showToast(tt('This browser does not give pages the clipboard over plain HTTP. Press Ctrl+V or use the paste command of your keyboard.'))
        return
      }
      read
        .then((t) => {
          if (pasteworthy(t)) importPayload(t)
          else showToast(tt(NOTHING_TO_PASTE))
        })
        .catch(() =>
          showToast(tt('This browser does not give pages the clipboard over plain HTTP. Press Ctrl+V or use the paste command of your keyboard.')),
        )
      return
    }
    // Read the clipboard NATIVELY (Win32 via Wails) — navigator.clipboard.readText()
    // reads WebView2's cache, which can hand back a value copied earlier instead of
    // what was just copied in another app. Fall back to the async API only if the
    // native read comes back empty.
    ClipboardService.Text()
      .then((text) => {
        if (pasteworthy(text)) {
          importPayload(text)
          return
        }
        // Nothing usable in either: say so — the item used to do nothing.
        const none = () => showToast(tt(NOTHING_TO_PASTE))
        const read = navigator.clipboard?.readText?.()
        if (!read) return none()
        read
          .then((t) => {
            if (pasteworthy(t)) importPayload(t)
            else none()
          })
          .catch(none)
      })
      .catch(() => showToast(tt(NOTHING_TO_PASTE)))
  })
  // qrToActiveTab imports a scanned QR payload.
  const qrToActiveTab = (text: string) => {
    text = (text || '').trim()
    if (!text) {
      showToast(tt('No QR code found'))
      return
    }
    if (!pasteworthy(text)) {
      showToast(tt('QR is not a config or subscription'))
      return
    }
    importPayload(text, tt('Added from QR'))
  }
  const scanQRFile = () => {
    QRService.ScanFile().then((r: any) => {
      if (r?.error) showToast(tt('Could not read a QR from that image'))
      else if (r?.text) qrToActiveTab(r.text)
      // Neither: the picker was closed. It used to say "No QR code found".
    })
  }
  const scanQRScreen = () => {
    showToast(tt('Scanning screen…'))
    QRService.ScanScreen().then((r: any) => {
      if (r?.error) showToast(tt('No QR code found on screen'))
      else qrToActiveTab(r?.text || '')
    })
  }

  // A vair:// link → the same routing as a paste: a subscription becomes a tab
  // source, configurations are pasted; on Sources a new tab is made first.
  // Asked about first: a link comes from somebody else.
  useWailsEvent('deeplink', (e: any) => {
    const payload = ((e?.data ?? '') + '').trim()
    if (!payload) return
    if (pasteworthy(payload)) setLinkPending(payload)
    else showToast(tt('Link has no config or subscription'))
  })
  // The one the app was LAUNCHED with is asked for — no startup race. By the
  // computer's own window: a web page open at that moment took it instead, and
  // the person at the computer was asked nothing.
  useEffect(() => {
    if (STANDALONE_AUTO || IS_REMOTE) return
    SettingsService.TakePendingDeepLink().then((dl) => {
      if (dl && pasteworthy(dl)) setLinkPending(dl)
    })
  }, [])
  return { importPayload, pasteFromClipboard, scanQRFile, scanQRScreen, suppressDelta, linkPending, setLinkPending }
}
