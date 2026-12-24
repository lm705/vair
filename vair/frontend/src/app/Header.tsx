import { useLayoutEffect, useRef, useState } from 'react'
import { ConfigService, TestService } from '../../bindings/vair/internal/services'
import { fmtBytes } from '../format'
import type { InspTab } from '../Inspector'
import { openLink } from '../remote'
import type { TT, View } from './types'
import type { useBulkTests } from './useBulkTests'
import type { Dock } from './useDock'
import type { Dpi } from './useDpi'
import { useWailsEvent } from './useEvent'

// The header: the figures of the view and of the traffic at the left, the
// controls at the right. English in every language, but for the sentences.
export default function Header({
  view,
  stats,
  conn,
  auto,
  autoLast,
  setAutoEnabled,
  dpi: d,
  tests,
  runTest,
  dock,
  inspTab,
  openInspector,
  toggleInspector,
  settingsOpen,
  openSettings,
  tt,
}: {
  view: View
  stats: any
  conn: any
  auto: boolean
  autoLast: any
  setAutoEnabled: (on: boolean) => void
  dpi: Dpi
  tests: ReturnType<typeof useBulkTests>
  runTest: (started: Promise<void>) => void
  dock: Dock
  inspTab: InspTab | null
  openInspector: (tab: InspTab) => void
  toggleInspector: () => void
  settingsOpen: boolean
  openSettings: () => void
  tt: TT
}) {
  const [traffic, setTraffic] = useState<any>(null) // the last stats_update
  useWailsEvent('stats_update', (e: any) => setTraffic(e?.data?.payload))
  const trafficEnabled = !traffic || traffic.enabled !== false
  const totalUp = traffic ? traffic.total_up : (stats?.total_up ?? 0)
  const totalDown = traffic ? traffic.total_down : (stats?.total_down ?? 0)
  const connected = conn?.status === 'connected'
  const autoSwitching = auto && autoLast?.state === 'switching'
  const { dpi, busy: dpiBusy } = d
  const { sort, filter, protos } = view

  // The "star it on GitHub" line in the header is shown only while the room
  // between the figures and the buttons holds it whole. Measured rather than
  // guessed from the window width: the room depends on which figures are shown,
  // the language (the Russian line is longer) and the font size.
  const starWrapRef = useRef<HTMLDivElement>(null)
  const starRef = useRef<HTMLAnchorElement>(null)
  const [starFits, setStarFits] = useState(false)
  // Whether the star line fits its room (see starFits). Hidden by visibility,
  // not removed, so it keeps its width and can be measured again: the room
  // changes with the window and the figures, the line with the language and
  // the font size, and the observer hears both.
  useLayoutEffect(() => {
    const wrap = starWrapRef.current
    const star = starRef.current
    if (!wrap || !star) return
    const check = () => setStarFits(star.offsetWidth <= wrap.clientWidth)
    check()
    const ro = new ResizeObserver(check)
    ro.observe(wrap)
    ro.observe(star)
    return () => ro.disconnect()
  }, [])

  return (
    <header>
      <div className="stats">
        <div className="stat">
          <span className="sv" id="s-tot">
            {stats?.configs ?? 0}
          </span>
          <span className="sl">configs</span>
        </div>
        <div className="stat">
          <span className="sv ok" id="s-ok">
            {stats?.ping_ok ?? 0}
          </span>
          <span className="sl">ping ok</span>
        </div>
        <div className="stat">
          <span className="sv err" id="s-er">
            {stats?.failed ?? 0}
          </span>
          <span className="sl">failed</span>
        </div>
        {/* .stat-best — hidden on narrow windows (see the 960px media query):
            the same numbers are visible in the table's ping/speed columns. */}
        <div className="stat stat-best">
          <span className="sv ms" id="s-ms">
            {stats?.best_ping ? stats.best_ping + 'ms' : '—'}
          </span>
          <span className="sl">best ping</span>
        </div>
        <div className="stat stat-best">
          <span className="sv sp" id="s-sp">
            {stats?.best_speed ? stats.best_speed.toFixed(1) + ' MB/s' : '—'}
          </span>
          <span className="sl">best speed</span>
        </div>
        {/* A TUN session the engine runs on its own (Hysteria2, TUIC,
            WireGuard, configurations without a certificate check) has no
            relay to count it: say so rather than show nothing at all. */}
        {trafficEnabled && connected && conn?.stats_unavailable && (
          <div className="stat traf" id="stat-session" title={tt('This connection runs inside the engine alone, so its traffic is not counted — neither for the session nor in the total.')}>
            <span className="sv tx" id="s-sess">
              {tt('not counted')}
            </span>
            <span className="sl">session</span>
          </div>
        )}
        {trafficEnabled && connected && traffic && !conn?.stats_unavailable && (
          <div className="stat traf" id="stat-session">
            <span className="sv tx" id="s-sess">
              ↑{fmtBytes(traffic.session_up)} ↓{fmtBytes(traffic.session_down)}
            </span>
            <span className="sl">session</span>
          </div>
        )}
        {trafficEnabled && (
          <div className="stat traf" id="stat-total">
            <span className="sv tx" id="s-totl">
              ↑{fmtBytes(totalUp)} ↓{fmtBytes(totalDown)}
            </span>
            <span className="sl">total</span>
          </div>
        )}
      </div>
      {/* A quiet line in the free room between the figures and the buttons:
          dim, and hidden whole rather than cut when the room is too narrow
          (starFits). Unlike the rest of the header it follows the language
          setting — it is a sentence, not a label. */}
      <div className="spacer hdr-star-wrap" ref={starWrapRef}>
        <a
          ref={starRef}
          className="hdr-star"
          style={starFits ? undefined : { visibility: 'hidden' }}
          aria-hidden={starFits ? undefined : true}
          title="github.com/lm705/vair"
          onClick={() => openLink('https://github.com/lm705/vair')}
        >
          {tt('Like Vair? Give it a star on GitHub')}
        </a>
      </div>
      <div className="ctrls">
        {/* AUTO and DPI, each two buttons in one frame: the switch, which
            turns the mode on or off and does nothing else, and ▾, which opens
            the inspector on that mode's tab — what it is doing and how it is
            set up. Turning AUTO on used to mean opening its window first, and
            the DPI setup lived two levels into Settings. English, like the
            rest of the header. */}
        <div className="bgroup hdr-mode">
          <button
            className={'btn ghost' + (auto ? ' on' : '') + (autoSwitching ? ' switching' : '')}
            id="btn-auto"
            aria-pressed={auto}
            title={auto ? 'Auto-connect on' + (autoLast?.current_name ? ' · ' + autoLast.current_name : '') + ' — click to turn off' : 'Auto-connect off — click to turn on: it picks the server and switches when one fails'}
            onClick={() => setAutoEnabled(!auto)}
          >
            auto
          </button>
          <button
            className={'btn ghost caret' + (inspTab === 'auto' ? ' on' : '')}
            id="btn-auto-panel"
            aria-label="Auto-connect panel"
            aria-expanded={inspTab === 'auto'}
            title="Auto-connect: candidates, what it is doing, settings"
            onClick={() => openInspector('auto')}
          >
            ▾
          </button>
        </div>
        <div className="bgroup hdr-mode">
          <button
            className={'btn ghost' + (dpiBusy ? ' busy' : dpi?.running ? ' on' : dpi?.conflict ? ' switching' : dpi?.note ? ' fail' : '')}
            id="btn-dpi"
            aria-pressed={!!dpi?.running}
            disabled={dpiBusy}
            title={
              dpiBusy
                ? 'The DPI bypass is starting'
                : dpi?.running
                  ? 'DPI bypass on · ' +
                  [dpi?.sites_on && 'sites: ' + (d.presetName || ''), dpi?.vpn_on && 'VPN servers: ' + d.vpnName]
                    .filter(Boolean)
                    .join(' · ') +
                  ' — click to turn both off'
                  : dpi?.conflict
                    ? 'Another DPI-bypass tool is running: ' + dpi.conflict + ' — ▾ for details'
                    : dpi?.note
                      ? 'The DPI bypass stopped — ▾ for why'
                      : 'DPI bypass off — click to turn on the bypasses that were on'
            }
            onClick={d.toggle}
          >
            {dpiBusy ? 'dpi…' : 'dpi'}
          </button>
          <button
            className={'btn ghost caret' + (inspTab === 'dpi' ? ' on' : '')}
            id="btn-dpi-panel"
            aria-label="DPI bypass panel"
            aria-expanded={inspTab === 'dpi'}
            title="DPI bypass: preset, sites, what the engine is doing"
            onClick={() => openInspector('dpi')}
          >
            ▾
          </button>
        </div>
        {/* One frame per group of buttons that belong together (.bgroup) —
            it replaces the dividers that used to stand between them. */}
        <div className="bgroup">
          <button className="btn ghost" id="btn-reload" onClick={() => ConfigService.Reload(view.tab)}>
            reload
          </button>
          <button
            className={'btn ghost' + (tests.exitRunning ? ' on' : '')}
            id="btn-ip-all"
            title={tests.exitRunning ? 'Click to stop' : 'Exit IP: the address each configuration in view leaves from'}
            onClick={() =>
              tests.exitRunning
                ? runTest(TestService.ExitAll('', '', [])) // re-call stops; skip the index scan
                : runTest(TestService.ExitAll(sort, filter, protos))
            }
          >
            {tests.exitRunning ? 'stop ip' : 'ip all'}
          </button>
          <button
            className={'btn ghost' + (tests.pingRunning ? ' on' : '')}
            id="btn-ping-all"
            title={tests.pingRunning ? 'Click to stop' : d.vpnBypassTitle}
            onClick={() =>
              tests.pingRunning
                ? runTest(TestService.PingAll('', '', [])) // re-call cancels; skip the index scan
                : runTest(TestService.PingAll(sort, filter, protos))
            }
          >
            {tests.pingRunning ? 'stop ping' : 'ping all'}
          </button>
          <button
            className={'btn ghost' + (tests.speedRunning ? ' on' : '')}
            id="btn-speed-all"
            title={tests.speedRunning ? 'Click to stop' : d.vpnBypassTitle}
            onClick={() =>
              tests.speedRunning
                ? runTest(TestService.SpeedAll('', '', [])) // re-call cancels; skip the index scan
                : runTest(TestService.SpeedAll(sort, filter, protos))
            }
          >
            {tests.speedRunning ? 'stop speed' : 'speed all'}
          </button>
        </div>
        <div className="bgroup">
          <button className={'btn ghost icon' + (dock.logsOpen ? ' on' : '')} id="btn-logs" title="Logs" onClick={dock.pressLogs}>
            {/* document/lines glyph — icon-only, like the settings gear */}
            <svg viewBox="0 0 16 16" fill="none" aria-hidden="true">
              <path d="M3 3h10M3 6.3h10M3 9.6h10M3 12.9h6" stroke="currentColor" strokeWidth="1.6" strokeLinecap="round" />
            </svg>
          </button>
          <button
            className={'btn ghost icon' + (dock.connsOpen ? ' on' : '')}
            id="btn-conns"
            title={tt('Connections')}
            onClick={dock.pressConns}
          >
            {/* two arrows passing each other — traffic, going both ways */}
            <svg viewBox="0 0 16 16" fill="none" aria-hidden="true">
              <path d="M2 5.5h9M8.5 3l2.5 2.5L8.5 8M14 10.5H5M7.5 8L5 10.5 7.5 13"
                stroke="currentColor" strokeWidth="1.5" strokeLinecap="round" strokeLinejoin="round" />
            </svg>
          </button>
          <button
            className={'btn ghost icon' + (inspTab ? ' on' : '')}
            id="btn-insp"
            title="Status panel: session, auto-connect, DPI bypass"
            aria-pressed={!!inspTab}
            onClick={toggleInspector}
          >
            {/* a window with its right-hand side marked off — the panel */}
            <svg viewBox="0 0 16 16" fill="none" aria-hidden="true">
              <rect x="2" y="3" width="12" height="10" rx="1.5" stroke="currentColor" strokeWidth="1.5" />
              <path d="M10 3v10" stroke="currentColor" strokeWidth="1.5" />
            </svg>
          </button>
          <button className={'btn ghost icon' + (settingsOpen ? ' on' : '')} id="btn-settings" title="Settings" onClick={openSettings}>
            ⚙
          </button>
        </div>
      </div>
    </header>
  )
}
