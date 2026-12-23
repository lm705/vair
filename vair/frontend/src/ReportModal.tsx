// The diagnostics report: what goes in, a few words about the problem, and
// where the file went. Nothing is sent from here — the user sends the file.
// Opened from Settings → System → Logs, from the connection bar after a failed
// connect, and in a test build from the inspector; see internal/report for what
// it holds.
import { useEffect, useState } from 'react'
import { t10 } from './i18n'
import { callError } from './callerr'
import CloseX from './closex'
import Check from './Check'
import { IS_REMOTE } from './remote'
import { SettingsService } from '../bindings/vair/internal/services'

export default function ReportModal({
  lang,
  logToFile,
  testers,
  onClose,
}: {
  lang: string
  logToFile: boolean
  // A test build: the file goes to the testers' chat.
  testers?: boolean
  onClose: () => void
}) {
  // The dialog's own language, as the inspector has one: EN/RU here switches
  // what the dialog says and nothing else. It starts at the program's language
  // and returns to it when that is changed in Settings.
  const [rlang, setRlang] = useState(lang === 'ru' ? 'ru' : 'en')
  useEffect(() => setRlang(lang === 'ru' ? 'ru' : 'en'), [lang])
  const tt = (en: string) => t10(rlang, en)
  const [note, setNote] = useState('')
  const [withLog, setWithLog] = useState(true)
  const [checks, setChecks] = useState(true)
  const [busy, setBusy] = useState(false)
  const [path, setPath] = useState('')
  const [err, setErr] = useState('')
  const save = () => {
    setBusy(true)
    setErr('')
    SettingsService.TesterReport({ note, with_log: withLog, checks })
      .then((p: string) => setPath(p))
      .catch((e: any) => setErr(tt(callError(e))))
      .finally(() => setBusy(false))
  }
  return (
    <div className="modal-overlay" onClick={(e) => e.target === e.currentTarget && onClose()}>
      <div className="modal-box report-modal">
        <div className="modal-head">
          <div className="modal-title">{tt('Diagnostics report')}</div>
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
            <div className="set-note">
              {testers
                ? tt('Send this file in the testers\' chat. Vair sends nothing itself.')
                : tt('Attach this file to an issue on GitHub or send it in Telegram. Vair sends nothing itself.')}
            </div>
            <div className="modal-btns">
              {/* The folder opens on the computer: not from a web page. */}
              {!IS_REMOTE && (
                <button className="btn ghost" onClick={() => SettingsService.OpenReportFolder()}>
                  {tt('Show the folder')}
                </button>
              )}
              <button className="btn primary" onClick={onClose}>
                {tt('Done')}
              </button>
            </div>
          </>
        ) : (
          <>
            <div className="set-note">{tt('What happened, and what you expected instead:')}</div>
            <textarea className="modal-input report-note" rows={4} value={note} onChange={(e) => setNote(e.target.value)} />
            <div className="set-note report-what">
              <div>{tt('The report is a zip file on the desktop. It holds:')}</div>
              <ul>
                <li>{tt('the versions of Vair, the helper, the engines and the DPI sets, and the system')}</li>
                <li>{tt('the settings, with passwords, keys and login names hidden')}</li>
                <li>{tt('the state of the connection, the kill-switch and the last leak check; what the connection runs with; the DPI bypass with the last results of both pickers')}</li>
                <li>{tt('the network adapters (VPN adapters left behind too), the routes, the DNS servers, the system proxy, and the DNS settings of Windows and of the browsers (of the browsers, only their secure DNS)')}</li>
                <li>{tt('other VPN clients, DPI bypasses and security programs found on this computer, the firewall rules for Vair\'s programs, and what other programs have set up in the system\'s traffic filtering')}</li>
                <li>{tt('the engines\' files with their checksums, and the configs Vair last gave them, with keys and passwords hidden')}</li>
                <li>{tt('from the Windows event log, the last 30 days: crashes and hangs of Vair\'s programs, failures of its service and drivers, antivirus detections of its files — and nothing else')}</li>
              </ul>
              <div>
                {tt('Public IP addresses, the host names of the VPN servers, the names of sites, the part of addresses after the host and the names of other accounts on this computer are replaced with tokens in every file; only the names Vair itself uses (its updates and checks) and the public DNS services stay, and the test sites of the picker in its results. From the service\'s log, the lines about other accounts are left out. Not collected: hardware addresses, Wi-Fi network names, the computer\'s name, the time zone, the rest of the running programs. The names of your configurations stay as you see them in the list. You can open the file and check it before sending.')}
              </div>
            </div>
            <Check checked={withLog} onChange={setWithLog} label={tt('Include the end of Vair\'s log and of its service\'s log')} />
            {withLog && (
              <div className="set-note report-log-note">
                {logToFile
                  ? tt('«Save logs to a file» is on: the report takes the end of the log file, earlier launches included.')
                  : tt('«Save logs to a file» is off (Settings → System): the report takes only the log of this launch, from memory. To keep the log of an earlier launch — one that crashed or was closed — turn that setting on before it happens.')}
              </div>
            )}
            <Check checked={checks} onChange={setChecks} label={tt('Check the network before saving')} />
            {checks && <div className="set-note report-log-note">{tt('A few seconds: how fast the system\'s DNS answers, whether DNS and connections reach the public DNS services (1.1.1.1, 8.8.8.8, 77.88.8.8), how far a request to the tunnel check address gets by each path, and whether the clock is right. Only these addresses are contacted, and the system\'s DNS is asked for github.com; nothing of yours is in the requests.')}</div>}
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
