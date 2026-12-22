import { Window } from '@wailsio/runtime'
import { AutoService, SettingsService } from '../../bindings/vair/internal/services'
import { IS_REMOTE } from '../remote'
import { STANDALONE_AUTO } from './types'

// The window's own title bar. Hidden when the compositor draws its decorations
// instead, which would stack two of them. The web interface runs in a browser
// with no native decoration, so it keeps this one regardless.
//
// onDoubleClick is the maximise gesture every desktop expects from a title bar.
// Windows gives it for free — the drag region is a caption hit-test there, and
// the window manager handles the double-click — so we must NOT add our own on
// top or the two toggles cancel each other out. GTK's move-drag has no such
// gesture, so on Linux this handler IS the gesture. Hence
// native_titlebar_gestures rather than an OS check.
export default function Titlebar({ caps, trayEnabled }: { caps: any; trayEnabled: boolean }) {
  if (!IS_REMOTE && caps?.custom_titlebar === false) return null
  return (
    <div
      id="titlebar"
      className="active"
      onDoubleClick={
        !IS_REMOTE && caps?.native_titlebar_gestures === false
          ? (e) => {
            // Only the drag area — double-clicking a window button must not
            // also maximise.
            if ((e.target as HTMLElement).closest('.tb-btns')) return
            Window.ToggleMaximise()
          }
          : undefined
      }
    >
      <div className="tb-drag" id="tb-drag">
        <div className="tb-logo">
          <img id="tb-logo-img" src="/icon.png" alt="" />
        </div>
        <span className="tb-appname">Vair</span>
      </div>
      {/* Native window controls are meaningless in browser (phone) mode — the
          page isn't a native window there. Hidden when remote. */}
      <div className="tb-btns" style={IS_REMOTE ? { display: 'none' } : undefined}>
        <button className="tb-btn" id="tb-min" title="Minimize" onClick={() => Window.Minimise()}>
          <svg width="10" height="1" viewBox="0 0 10 1">
            <rect width="10" height="1" fill="currentColor" />
          </svg>
        </button>
        <button className="tb-btn" id="tb-max" title="Maximize" onClick={() => Window.ToggleMaximise()}>
          <svg width="9" height="9" viewBox="0 0 9 9">
            <rect x="0.5" y="0.5" width="8" height="8" fill="none" stroke="currentColor" strokeWidth="1" />
          </svg>
        </button>
        <button
          className="tb-btn tb-close"
          id="tb-close"
          title="Close"
          onClick={() => {
            if (STANDALONE_AUTO) AutoService.CloseAuto()
            // The capability check is not redundant with the setting: a
            // profile carried over from a machine that HAD a tray still says
            // tray_enabled, and honouring it here would hide the window into
            // nothing.
            else if (trayEnabled && caps?.tray !== false) Window.Hide()
            else SettingsService.Quit() // 1.10 default: ✕ really quits
          }}
        >
          <svg width="10" height="10" viewBox="0 0 10 10">
            <line x1="0" y1="0" x2="10" y2="10" stroke="currentColor" strokeWidth="1.2" />
            <line x1="10" y1="0" x2="0" y2="10" stroke="currentColor" strokeWidth="1.2" />
          </svg>
        </button>
      </div>
    </div>
  )
}
