// Remote (phone / browser) mode. When the app is opened over the LAN from a
// browser, it's served by the in-process HTTP server instead of running inside
// the native WebView2 — so the WebView2 bridge is absent, native calls (window
// controls, tray, file dialogs, screen capture, second windows) don't work, and
// Wails events aren't pushed in the usual way. We detect that and stream events
// over Server-Sent Events instead.

// IS_REMOTE is set by the remote server, which stamps every page IT serves with
// window.__VAIR_REMOTE__. Anything without the stamp is the native window.
//
// This used to test for window.chrome.webview — the WebView2 bridge. That object
// only exists on Windows, so the NATIVE Linux app (WebKitGTK) matched the
// "remote browser" branch: it hid its own window controls, opened a redundant
// event stream, and took the browser path everywhere IS_REMOTE is checked.
// Asking the server is platform-neutral and can't drift with the webview.
import { SettingsService } from '../bindings/vair/internal/services'

export const IS_REMOTE = (window as any).__VAIR_REMOTE__ === true

// REMOTE_RESYNC is raised in the page once events flow again after a gap: what
// happened in between was sent to nobody, so the window asks for it (App).
// The server raises it too, for a page that did not keep up (stream.go).
export const REMOTE_RESYNC = 'remote_resync'

// REMOTE_LOST is raised in the page when the program has been out of reach for
// a while, and with '' when it is back.
export const REMOTE_LOST = 'remote_lost'
export type Lost = '' | 'gone' | 'key' // 'key': it answers, but not to this key any more

// The server says something at least every 10 s (sseHub.serve). A stream silent
// for longer than this is dead, whatever the browser believes: when a phone
// sleeps or changes networks nobody tells its end that the connection is gone.
const STREAM_SILENT_MS = 25_000

// A stream that is back sooner than this was not worth a word: a change of the
// port or the key restarts the server.
const LOST_AFTER_MS = 6000

// reopen starts the event stream anew; set while there is one.
let reopen = () => {}

// startRemoteEvents pipes Server-Sent Events from /wails/events into the Wails
// runtime, so every existing Events.On(...) listener fires just as it does in the
// desktop app. The page was loaded with ?key=<token>, which set an auth cookie;
// the EventSource is same-origin so it carries that cookie automatically.
//
// EventSource reconnects by itself after an error, but not after silence, and
// either way the events of the gap are lost: the page went on showing a
// connection that had ended, until something else happened to change.
export function startRemoteEvents() {
  if (!IS_REMOTE) return
  const dispatch = (ev: any) => (window as any)._wails?.dispatchWailsEvent?.(ev)
  let es: EventSource | null = null
  let heard = Date.now()
  let hadStream = false
  let lostAt = 0 // when the stream was found to have ended; 0 while it is up
  let told: Lost = ''
  const tell = (why: Lost) => {
    if (why === told) return
    told = why
    dispatch({ name: REMOTE_LOST, data: why })
  }
  const open = () => {
    es?.close()
    heard = Date.now()
    es = new EventSource('/wails/events')
    es.onopen = () => {
      heard = Date.now()
      lostAt = 0
      tell('')
      if (hadStream) dispatch({ name: REMOTE_RESYNC, data: null })
      hadStream = true
    }
    es.onmessage = (e) => {
      heard = Date.now()
      try {
        dispatch(JSON.parse(e.data))
      } catch {
        /* ignore malformed frame */
      }
    }
    es.addEventListener('ping', () => {
      heard = Date.now()
    })
    es.onerror = () => {
      lostAt = lostAt || Date.now()
    }
  }
  reopen = open
  open()
  const check = () => {
    if (Date.now() - heard > STREAM_SILENT_MS) {
      lostAt = lostAt || Date.now()
      open()
    }
    if (lostAt && Date.now() - lostAt > LOST_AFTER_MS)
      whyLost().then((why) => {
        if (lostAt) tell(why)
      })
  }
  setInterval(check, 5000)
  // Timers stop in a page nobody looks at; coming back to it is the moment its
  // contents matter.
  document.addEventListener('visibilitychange', () => {
    if (!document.hidden) check()
  })
  window.addEventListener('online', open)
}

// whyLost asks the server itself: a refusal means that it runs and the key this
// page came with is not the one any more.
const whyLost = (): Promise<Lost> =>
  fetch('/', { method: 'HEAD', cache: 'no-store', signal: AbortSignal.timeout(4000) }).then(
    (r) => (r.status === 403 ? 'key' : 'gone'),
    () => 'gone',
  )

// takeRemoteKey has this page go on with a new key. "New key" pressed on a web
// page cut off that very page along with every other.
export function takeRemoteKey(key?: string) {
  if (!IS_REMOTE || !key) return
  fetch('/?key=' + encodeURIComponent(key), { cache: 'no-store' }).then(
    () => reopen(),
    () => {},
  )
}

// followPort takes the page along when the web interface moves to another port:
// p is the port in the settings, 0 for the usual one. The server is given a
// moment to come up there.
let port: number | undefined
export function followPort(p?: number) {
  if (!IS_REMOTE) return
  const now = p || 19876
  if (port !== undefined && now !== port) setTimeout(() => (location.port = String(now)), 3000)
  port = now
}

// openLink opens a web address where the person is: in the browser they are
// holding when the interface is opened over the network, in the computer's
// default browser from the desktop window. From a phone it used to open on the
// computer, out of sight.
export function openLink(url: string) {
  if (IS_REMOTE) {
    window.open(url, '_blank', 'noopener,noreferrer')
    return
  }
  SettingsService.OpenURL(url)
}
