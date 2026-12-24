import { useEffect, useState } from 'react'
import SessionModal from './SessionModal'
import AutoModal from './AutoModal'
import DpiPanel from './DpiPanel'
import CloseX from './closex'
import { t10 } from './i18n'
import { HintLang } from './hints'

// The inspector (3.0.0): one panel at the right of the table for everything
// that changes by itself while the program works — what the session runs with,
// what AUTO is doing, what the DPI bypass is doing. These used to be a dialog
// over the table (Session), a window of its own (AUTO) and a section two levels
// into Settings (DPI): three places, each of which hid the list of servers
// while it was open.
//
// It is closed until asked for. Turning AUTO or the bypass on is a click on
// their buttons in the header and does not open it; it opens from its own
// button in the header, from the ▾ beside AUTO or DPI (on that tab), from the
// bypass chip and the "i" in the connection bar (on DPI and SESSION), and a
// second click on the same control closes it, as does Esc.

export type InspTab = 'session' | 'auto' | 'dpi'

export default function Inspector({
  tab,
  onTab,
  onClose,
  lang,
  stg,
  apply,
  auto,
  setAutoEnabled,
  autoLast,
  conn,
  tabs,
  dpi,
  dpiMan,
  dpiBusy,
  dpiToggle,
  onDpiPart,
  onDpiUpdate,
  dpiPick,
  onPickStart,
  onPickCancel,
  onUsePreset,
  vpnPick,
  onVPNPickStart,
  onVPNPickCancel,
  onUseVPN,
  onReport,
}: {
  tab: InspTab
  onTab: (t: InspTab) => void
  onClose: () => void
  lang: string
  stg: any
  apply: (patch: Record<string, any>) => void
  auto: boolean
  setAutoEnabled: (on: boolean) => void
  autoLast: any
  conn: any
  tabs: any[]
  dpi: any
  dpiMan: any
  dpiBusy: boolean
  dpiToggle: boolean | null
  onDpiPart: (part: 'sites' | 'vpn', on: boolean) => void
  onDpiUpdate: () => Promise<string>
  dpiPick: any
  onPickStart: (group: string) => Promise<string>
  onPickCancel: () => void
  onUsePreset: (id: string) => void
  vpnPick: any
  onVPNPickStart: (kind: string, group: string) => Promise<string>
  onVPNPickCancel: () => void
  onUseVPN: (id: string) => void
  // onReport opens the testers' report; absent in a release build.
  onReport?: () => void
}) {
  // The panel's own language. Its EN/RU switches what the panel says — the
  // sessions, AUTO and the bypass are mostly prose, read here — and nothing
  // else: the program keeps the language set in Settings. It starts at that
  // language and returns to it when it is changed there.
  const [plang, setPlang] = useState(lang === 'ru' ? 'ru' : 'en')
  useEffect(() => setPlang(lang === 'ru' ? 'ru' : 'en'), [lang])
  const tt = (en: string) => t10(plang, en)
  // Esc closes the panel — unless something above it (a dialog, a menu, a hint)
  // is open, which takes the key first.
  useEffect(() => {
    const esc = (e: KeyboardEvent) => {
      if (e.key !== 'Escape' || e.defaultPrevented) return
      if (document.querySelector('.modal-overlay,.ctx-menu,.tab-dd-menu,.hint-pop,.vsel-list')) return
      onClose()
    }
    window.addEventListener('keydown', esc)
    return () => window.removeEventListener('keydown', esc)
  }, [onClose])

  const dpiDot = dpiBusy ? 'busy' : dpi?.running ? 'on' : dpi?.conflict ? 'warn' : dpi?.note ? 'fail' : ''
  const item = (id: InspTab, label: string, dot?: string) => (
    <button
      type="button"
      role="tab"
      id={'insp-tab-' + id}
      aria-selected={tab === id}
      className={'insp-tab' + (tab === id ? ' on' : '')}
      onClick={() => onTab(id)}
    >
      {dot !== undefined && <span className={'ml-dot ' + dot} />}
      {label}
    </button>
  )

  return (
    <aside className="insp" id="insp" aria-label="Inspector">
      <div className="insp-tabs" role="tablist">
        {/* English, like the rest of the main window's own chrome. */}
        {item('session', 'session')}
        {item('auto', 'auto', auto ? 'on' : '')}
        {item('dpi', 'dpi', dpiDot)}
        {/* The panel's language (plang above), not the program's. */}
        {/* The tools on the right, as one group: when the panel is narrowed
            past what the row holds, they go to a line of their own instead of
            off the edge of the window. */}
        <div className="insp-tools">
          {onReport && (
            <button type="button" className="insp-report" id="btn-report" onClick={onReport} title={tt('Report for the developer')}>
              report
            </button>
          )}
          <div className="seg-group insp-lang" role="group" aria-label={tt('Language')} title={tt('Language')}>
            {(['en', 'ru'] as const).map((l) => (
              <button
                key={l}
                type="button"
                className={'seg-btn' + (plang === l ? ' active' : '')}
                aria-pressed={plang === l}
                onClick={() => setPlang(l)}
              >
                {l}
              </button>
            ))}
          </div>
          <CloseX className="insp-x" onClick={onClose} title={tt('Close')} />
        </div>
      </div>
      {/* Keyed by the tab: each one opens at its top, not where the last was left. */}
      <div key={tab} className="insp-body" role="tabpanel" aria-labelledby={'insp-tab-' + tab}>
        <HintLang lang={plang}>
        {tab === 'session' && <SessionModal embedded lang={plang} onClose={onClose} />}
        {tab === 'auto' && stg && (
          <AutoModal
            embedded
            stg={stg}
            apply={apply}
            auto={auto}
            setAutoEnabled={setAutoEnabled}
            autoLast={autoLast}
            conn={conn}
            tabs={tabs}
            lang={plang}
            onClose={onClose}
          />
        )}
        {tab === 'dpi' && (
          <DpiPanel
            lang={plang}
            stg={stg}
            apply={apply}
            dpi={dpi}
            dpiMan={dpiMan}
            dpiBusy={dpiBusy}
            dpiToggle={dpiToggle}
            onPart={onDpiPart}
            onUpdate={onDpiUpdate}
            pick={dpiPick}
            onPickStart={onPickStart}
            onPickCancel={onPickCancel}
            onUsePreset={onUsePreset}
            vpnPick={vpnPick}
            onVPNPickStart={onVPNPickStart}
            onVPNPickCancel={onVPNPickCancel}
            onUseVPN={onUseVPN}
          />
        )}
        </HintLang>
      </div>
    </aside>
  )
}
