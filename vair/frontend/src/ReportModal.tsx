// The testers' report (3.0.0 test builds): what goes in, a few words about the
// problem, and where the file went. Nothing is sent from here — the tester
// sends the file. Only a build made with the "testers" tag shows the button
// that opens this (caps.tester_report); see core/report.go for what it holds.
import { useEffect, useState } from 'react'
import { t10 } from './i18n'
import { callError } from './callerr'
import CloseX from './closex'
import Check from './Check'
import { SettingsService } from '../bindings/vair/internal/services'

export default function ReportModal({ lang, logToFile, onClose }: { lang: string; logToFile: boolean; onClose: () => void }) {
  // The dialog's own language, as the inspector has one: EN/RU here switches
  // what the dialog says and nothing else. It starts at the program's language
  // and returns to it when that is changed in Settings.
  const [rlang, setRlang] = useState(lang === 'ru' ? 'ru' : 'en')
  useEffect(() => setRlang(lang === 'ru' ? 'ru' : 'en'), [lang])
  const tt = (en: string) => t10(rlang, en)
  const [note, setNote] = useState('')
  const [provider, setProvider] = useState('')
  const [city, setCity] = useState('')
  const [withLog, setWithLog] = useState(true)
  const [busy, setBusy] = useState(false)
  const [path, setPath] = useState('')
  const [err, setErr] = useState('')
  const save = () => {
    setBusy(true)
    setErr('')
    SettingsService.TesterReport({ note, provider, city, with_log: withLog } as any)
      .then((p: string) => setPath(p))
      .catch((e: any) => setErr(tt(callError(e))))
      .finally(() => setBusy(false))
  }
  return (
    <div className="modal-overlay" onClick={(e) => e.target === e.currentTarget && onClose()}>
      <div className="modal-box report-modal">
        <div className="modal-head">
          <div className="modal-title">{tt('Report for the developer')}</div>
          <div className="seg-group report-lang" role="group" aria-label={tt('Language')} title={tt('Language')}>
            {(['en', 'ru'] as const).map((l) => (
              <button
                key={l}
                type="button"
                className={'seg-btn' + (rlang === l ? ' active' : '')}
                aria-pressed={rlang === l}
                onClick={() => setRlang(l)}
              >
                {l}
              </button>
            ))}
          </div>
          <CloseX onClick={onClose} title={tt('Close')} />
        </div>
        {path ? (
          <>
            <div className="set-note">{tt('The report is saved:')}</div>
            <div className="report-path">{path}</div>
            <div className="set-note">{tt('Send this file in the testers\' chat. Vair sends nothing itself.')}</div>
            <div className="modal-btns">
              <button className="btn ghost" onClick={() => SettingsService.OpenReportFolder()}>
                {tt('Show the folder')}
              </button>
              <button className="btn primary" onClick={onClose}>
                {tt('Done')}
              </button>
            </div>
          </>
        ) : (
          <>
            <div className="set-note">{tt('What happened, and what you expected instead:')}</div>
            <textarea className="modal-input report-note" rows={4} value={note} onChange={(e) => setNote(e.target.value)} />
            <div className="report-row">
              <input
                className="modal-input"
                placeholder={tt('Provider (optional)')}
                value={provider}
                onChange={(e) => setProvider(e.target.value)}
              />
              <input className="modal-input" placeholder={tt('City (optional)')} value={city} onChange={(e) => setCity(e.target.value)} />
            </div>
            <div className="set-note report-what">
              <div>{tt('The report is a zip file on the desktop. It holds:')}</div>
              <ul>
                <li>{tt('the versions of Vair, the helper, the engines and the DPI sets, and the system')}</li>
                <li>{tt('the settings, with passwords, keys and login names hidden')}</li>
                <li>{tt('what the connection runs with, and the state of the DPI bypass with the last results of both pickers')}</li>
                <li>{tt('the network adapters by name, without addresses')}</li>
              </ul>
              <div>
                {tt('Public IP addresses, the host names of the VPN servers and the names of sites are replaced with tokens in every file; only the names Vair itself uses (its updates and checks) stay, and the test sites of the picker in its results. You can open the file and check it before sending.')}
              </div>
            </div>
            <Check checked={withLog} onChange={setWithLog} label={tt('Include the end of Vair\'s log')} />
            {withLog && (
              <div className="set-note report-log-note">
                {logToFile
                  ? tt('«Save logs to a file» is on: the report takes the end of the log file, earlier launches included.')
                  : tt('«Save logs to a file» is off (Settings → System): the report takes only the log of this launch, from memory. To keep the log of an earlier launch — one that crashed or was closed — turn that setting on before it happens.')}
              </div>
            )}
            {err && <div className="set-note" style={{ color: 'var(--red)' }}>{err}</div>}
            <div className="modal-btns">
              <button className="btn ghost" onClick={onClose}>
                {tt('Cancel')}
              </button>
              <button className="btn primary" disabled={busy} onClick={save}>
                {busy ? tt('Saving…') : tt('Save the report')}
              </button>
            </div>
          </>
        )}
      </div>
    </div>
  )
}
