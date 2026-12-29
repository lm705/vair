import { useEffect, useState } from 'react'
import { ConnService } from '../../bindings/vair/internal/services'
import BlockedChip from '../BlockedChip'
import { copyText } from '../clipboard'
import { fmtUptime } from '../format'
import type { InspTab } from '../Inspector'
import ModeInfo from '../ModeInfo'
import { blockGapText, endReasonText } from '../reasons'
import { ROUTE_CHIP, routeOf } from '../routing'
import type { ShowToast, TT } from './types'
import type { Connection } from './useConnection'
import type { Dpi } from './useDpi'

// The time a session has been up. The program says it with every change of the
// connection; between two of them it is read off the clock. Counting the ticks
// fell behind: a window in the background gets one a minute.
function useUptime(conn: any): number {
  const [up, setUp] = useState(0)
  useEffect(() => {
    const said = conn?.uptime_sec || 0
    setUp(said)
    if (conn?.status !== 'connected') return
    const from = Date.now()
    const tick = setInterval(() => setUp(said + Math.floor((Date.now() - from) / 1000)), 1000)
    return () => clearInterval(tick)
  }, [conn])
  return up
}

// The mark of a protection that is switched on and not in force (core gaps.go), and
// what gets out without it.
function gapText(what: string, proxy: boolean, tt: TT): [mark: string, says: string] {
  switch (what) {
    case 'ipv6':
      return [
        tt('IPv6 not blocked'),
        tt('IPv6 is set to “Blocked”, but the block could not be put up. Some programs can use IPv6 past the VPN. The connection is still open.'),
      ]
    case 'persistent':
      return [
        tt('persistent kill-switch not working'),
        tt('The persistent kill-switch is on, but its block could not be put up. Without the VPN, traffic will use the normal connection. The connection is still open.'),
      ]
  }
  return [
    tt('kill-switch not working'),
    proxy
      ? tt('The kill-switch is on, but its block could not be put up. Programs that do not use the proxy go out past the VPN. The connection is still open.')
      : tt('The kill-switch is on, but its block could not be put up. If the tunnel drops, traffic goes out past the VPN. On Windows, programs bound to the physical network adapter already go around the tunnel. The connection is still open.'),
  ]
}

// The connection bar: what the machine's traffic goes through now, the figures
// of the session, and the mode the next one starts in. English in every
// interface language, but for the tooltips and what warns: a reason, a server
// that stopped answering, the block.
export default function ConnBar({
  c,
  dpi: d,
  stg,
  caps,
  acquirePrivilege,
  inspTab,
  openInspector,
  onReport,
  showToast,
  lang,
  tt,
}: {
  c: Connection
  dpi: Dpi
  stg: any
  caps: any
  acquirePrivilege: () => void
  inspTab: InspTab | null
  openInspector: (tab: InspTab) => void
  onReport: () => void
  showToast: ShowToast
  lang: string
  tt: TT
}) {
  const { conn, connPing, exit, selectedMode, pickMode } = c
  const { dpi } = d
  const uptime = useUptime(conn)
  const connected = !!conn && conn.status === 'connected'
  const connecting = conn?.status === 'connecting'
  const isError = conn?.status === 'error'
  const isActive = connected || connecting || isError
  const isProxy = conn?.mode !== 'tun'
  // The bypass running with no VPN is a state of its own: traffic IS being
  // handled, and a bar reading DISCONNECTED in grey said the opposite.
  const dpiOnly = !isActive && conn?.status !== 'disconnecting' && !!dpi?.running
  const stateCls = connected
    ? isProxy
      ? 'cp'
      : 'conn-tun'
    : connecting
      ? 'cc'
      : isError
        ? 'ce'
        : dpiOnly
          ? 'conn-dpi'
          : ''
  // TUN needs privilege: a click while it is missing offers to get it
  // instead of selecting a mode that cannot start ("no_helper" is the Linux
  // case, "no_service" the Windows service gone). Any other reason is not
  // something a click can fix, so the click does nothing rather than pretend.
  const tunCanAcquire = ['not_admin', 'no_helper', 'no_service'].includes(caps?.tun_block_reason)
  const pickTunMode = () => {
    if (caps?.tun_ready === false) {
      if (tunCanAcquire) acquirePrivilege()
      return
    }
    pickMode('tun')
  }
  // "SYSTEM PROXY" only when the OS setting really points at us. It does not
  // when the user turned that off in settings, and it cannot on a desktop with
  // no backend to drive (see Capabilities.SystemProxyBackend) — in both cases
  // only apps explicitly aimed at the local port are tunnelled, and claiming
  // otherwise is how "the VPN doesn't work" reports get written.
  // A session that is up but still being asked whether anything goes through
  // it says so: "connected" with an uptime used to stand on a dead server for
  // up to twenty seconds, until the check failed.
  const checking = connected && !!conn?.checking
  // The main window — header, table, connection bar — is English in every
  // interface language, by design since 1.10; dialogs, menus and messages are
  // translated.
  const clabel =
    checking
      ? isProxy
        ? 'CHECKING…'
        : 'CHECKING TUN…'
      : connected
        ? isProxy
          ? conn?.system_proxy
            ? 'SYSTEM PROXY'
            : 'LOCAL PROXY'
          : 'TUN MODE'
        : connecting
          ? conn?.mode === 'tun'
            ? 'STARTING TUN…'
            : 'CONNECTING…'
          : conn?.status === 'disconnecting'
            ? 'DISCONNECTING…'
            : isError
              ? 'ERROR'
              : dpiOnly
                ? 'DPI ONLY'
                : 'DISCONNECTED'
  const copyAddr = (port: number) => {
    copyText('127.0.0.1:' + port)
    showToast(tt('Copied') + ': 127.0.0.1:' + port)
  }

  return (
    <div id="conn-bar" className={stateCls}>
      <div className={'cdot' + (stateCls ? ' ' + stateCls : '')} id="cdot" />
      <span id="clabel" className={stateCls}>
        {clabel}
      </span>
      {/* What the running session was actually built with. One mark rather
          than a row of chips: the bar is narrow, and the panel behind it has
          room to grow. */}
      <button
        className="hint-i sess-i"
        title={tt('What this session is running with')}
        aria-label={tt('What this session is running with')}
        aria-expanded={inspTab === 'session'}
        onClick={() => openInspector('session')}
      >
        i
      </button>
      <span id="cdetail">
        {connected &&
          (conn.chain && conn.chain.length > 1 ? (
            <>
              chain:{' '}
              {[...conn.chain, ...(conn.exit ? [conn.exit] : [])].map((h: string, i: number, hops: string[]) => (
                <span key={i}>
                  <span>{h}</span>
                  {i < hops.length - 1 ? ' → ' : ''}
                </span>
              ))}
              {checking ? '' : ' · ' + fmtUptime(uptime)}
            </>
          ) : (
            <>
              via <span>{conn.entry_name}</span>
              {checking ? '' : ' · ' + fmtUptime(uptime)}
            </>
          ))}
        {/* Another server is being tried while this one goes on working. */}
        {connected && conn.next_name && ' · trying ' + conn.next_name + '…'}
        {connecting && <span>{conn?.entry_name}</span>}
        {dpiOnly && (
          <>
            no VPN · bypass on <span>{dpi.routed || 0} sites</span>
          </>
        )}
        {/* An error longer than the bar is cut off by the layout, and the part
            that gets cut is usually the half that says what to do about it.
            The whole sentence is on the hover. */}
        {isError && (
          <span className="conn-err" style={{ color: 'var(--red)' }} title={endReasonText(conn?.error || '', tt) || tt('unknown error')}>
            {endReasonText(conn?.error || '', tt) || tt('unknown error')}
          </span>
        )}
      </span>
      {/* The firewall block is standing with nothing connected: the machine
          has no way out, and without this nothing on screen would say why.
          Clicking it releases the block — the same thing disconnecting does,
          reachable when there is nothing to disconnect from. */}
      {/* Only at rest. Connecting and disconnecting pass through the block on
          purpose — it goes up before the tunnel and comes down after it, so
          nothing leaves outside the tunnel in between — and a chip offering
          to lift it for that half-second read as something gone wrong. */}
      {conn?.blocked && (conn.status === 'idle' || conn.status === 'error') && <BlockedChip tt={tt} />}
      {/* After a failed connect the report that says why is one click away:
          the state it records — the error, the blocks, the routes — is the
          state on screen now, and gone by the next attempt. */}
      {isError && (
        <button
          className="pchip"
          title={tt('Save a diagnostics report: a zip file on the desktop with what a diagnosis of this error needs. Nothing is sent.')}
          onClick={onReport}
        >
          {tt('save diagnostics')}
        </button>
      )}
      {/* The server stopped answering and nothing acts on it — AUTO is off or has
          no other server, and "Disconnect when the server stops answering" is off:
          the connection stays up, and this is the only place that says it carries
          nothing. */}
      {connected && conn?.no_answer && (
        <span
          className="pchip silent-chip"
          title={tt('Nothing has come back from the server for a while. The connection is still open. Connect to another server: AUTO does it by itself when its candidate tabs have one. With AUTO off, “Disconnect when the server stops answering” closes such a connection.')}
        >
          {tt('server not answering')}
        </span>
      )}
      {/* A protection that is switched on and could not be put up: the connection
          works without it, and this says so for as long as it lasts. A reconnect
          tries again. */}
      {connected &&
        (conn.gaps || []).map((g: { what: string; why: string }) => {
          const [mark, says] = gapText(g.what, isProxy, tt)
          return (
            <button
              key={g.what}
              className="pchip gap-chip"
              disabled={c.reconnecting}
              title={[says, tt('Reason') + ': ' + blockGapText(g.why, tt), tt('Click to reconnect and try again.')].join('\n')}
              onClick={c.reconnect}
            >
              {mark}
            </button>
          )
        })}
      {connected && (conn.conn_raw || (conn.chain_raws && conn.chain_raws.length > 0)) && (
        /* Copy the CONNECTED config — handy when its row is gone from the tab
           (source refreshed, filtered out, deleted). Copies every hop for a
           chain, one per line. */
        <span
          id="ccopy"
          className={'cping ccopy' + (c.copied ? ' ok' : '')}
          title={tt('Copy the connected config')}
          onClick={c.copyConnected}
        >
          {c.copied ? 'copied' : 'copy'}
        </span>
      )}
      {connected && !checking && (
        <span
          id="cping"
          className={'cping' + (connPing?.st === 'ok' ? ' ok' : connPing?.st === 'failed' ? ' failed' : connPing?.st === 'testing_ping' ? ' testing' : '')}
          title="Round-trip time through the connection. Click to measure."
          onClick={c.rePingConn}
        >
          {connPing?.st === 'testing_ping'
            ? 'pinging…'
            : connPing?.st === 'ok'
              ? connPing.delay + 'ms'
              : connPing?.st === 'failed'
                ? 'ping ✕'
                : 'ping'}
        </span>
      )}
      {connected && !checking && (
        <span
          id="cexit"
          className={'cexit' + (exit?.cls ? ' ' + exit.cls : '')}
          title={exit?.title || tt('Check the public exit IP and country as seen from the other end of the tunnel')}
          onClick={c.doCheckExit}
        >
          {exit?.label || '🌍 check IP'}
        </span>
      )}
      {/* className="on" rather than an inline display, so the narrow-window
          media query can hide these chips (inline styles always win). */}
      {connected && (
        <div id="cports" className="on">
          {isProxy ? (
            <>
              <div
                className="pchip"
                title="Copy the address"
                onClick={() => copyAddr(conn.http_port)}
              >
                HTTP&nbsp;<b>{conn.http_port}</b>
              </div>
              <div
                className="pchip"
                title="Copy the address"
                onClick={() => copyAddr(conn.socks_port)}
              >
                SOCKS5&nbsp;<b>{conn.socks_port}</b>
              </div>
            </>
          ) : (
            <>
              <div className="pchip">
                TUN&nbsp;<b>{conn.tun_iface || 'vair-tun'}</b>
              </div>
              {/* "all traffic routed" was shown in every routing mode; a session
                  that keeps countries, sites or programs out says so. Not beside
                  the mark that some of it may go past the tunnel. */}
              {!conn.gaps?.length && (
                <div className="pchip" style={{ pointerEvents: 'none', color: 'var(--dim)' }}>
                  {conn.all_routed ? 'all traffic through the tunnel' : ROUTE_CHIP[routeOf(conn.routing_mode, stg?.ru_sites_direct)] || 'by the routing rules'}
                </div>
              )}
            </>
          )}
        </div>
      )}
      {/* The bypass, wherever traffic is going: its preset while it runs, and
          the reason while it does not although it was on. */}
      {dpi?.running && (
        <div
          className="pchip dpi-chip"
          id="cdpi"
          title={
            'DPI bypass on · ' +
            [dpi.sites_on && (dpi.routed || 0) + ' sites', dpi.vpn_on && 'VPN servers: ' + d.vpnName].filter(Boolean).join(' · ') +
            ' — click for details'
          }
          onClick={() => openInspector('dpi')}
        >
          <span className="ml-dot dpi" />
          DPI&nbsp;<b>{dpi.sites_on ? d.presetName : 'VPN · ' + d.vpnNameOf(dpi.vpn || '')}</b>
        </div>
      )}
      {!dpi?.running && (dpi?.conflict || dpi?.note) && (
        <div
          className="pchip silent-chip"
          id="cdpi"
          style={{ cursor: 'pointer' }}
          title={dpi?.conflict ? 'Another DPI-bypass tool is running: ' + dpi.conflict : tt(dpi.note)}
          onClick={() => openInspector('dpi')}
        >
          {dpi?.conflict ? 'DPI blocked · ' + dpi.conflict : 'DPI stopped'}
        </div>
      )}
      {/* The settings, or the sites of the DPI bypass, are not the ones this
          session was made with (core outdated.go). */}
      {connected && conn.outdated && (
        <button
          className="pchip pend-chip"
          id="cpend"
          title={tt('The settings or the DPI bypass sites have changed since this connection started. Click to reconnect to the same server and apply the changes.')}
          disabled={c.reconnecting}
          onClick={c.reconnect}
        >
          {c.reconnecting ? 'reconnecting…' : 'reconnect to apply'}
        </button>
      )}
      {!isActive && conn?.status !== 'disconnecting' && (
        <div className="mode-wrap" id="mode-wrap">
          <ModeInfo lang={lang} />
          <div className="bgroup">
            <button
              className={'mpill' + (selectedMode === 'proxy' ? ' sel-proxy' : '')}
              id="mp-proxy"
              onClick={() => pickMode('proxy')}
            >
              proxy
            </button>
            <button
              className={
                'mpill' +
                (selectedMode === 'tun' ? ' sel-tun' : '') +
                (caps?.tun_ready === false ? ' off' : '')
              }
              id="mp-tun"
              onClick={pickTunMode}
            >
              tun
            </button>
          </div>
          {/* The note says WHY TUN is unavailable, and the reason comes from
              the backend rather than being inferred here. Inferring it read
              "requires admin" on Linux, where elevation would change nothing:
              TUN needs the privileged helper, and offering a relaunch-as-root
              that cannot help is worse than saying so. */}
          {caps?.tun_ready === false && caps?.tun_block_reason && (
            <span
              className="mtip"
              id="mtip"
              style={tunCanAcquire ? undefined : { cursor: 'default' }}
              title={
                caps.tun_block_reason === 'not_admin'
                  ? 'Restart Vair as Administrator'
                  : caps.tun_block_reason === 'no_helper'
                    ? tt('Installs a small system service that creates the tunnel. Asked once.')
                    : caps.tun_block_reason === 'no_service'
                      ? tt('Starts the Vair helper service, or reinstalls it after one administrator prompt.')
                      : undefined
              }
              onClick={() => tunCanAcquire && acquirePrivilege()}
            >
              {caps.tun_block_reason === 'not_admin'
                ? 'requires admin ↗'
                : caps.tun_block_reason === 'no_helper'
                  ? tt('install helper ↗')
                  : caps.tun_block_reason === 'no_service'
                    ? 'repair service ↗'
                    : caps.tun_block_reason === 'no_singbox'
                      ? 'sing-box not found'
                      : tt('not available on this system')}
            </span>
          )}
        </div>
      )}
      {isActive && (
        <button className="btn red" id="btn-dc" onClick={() => ConnService.Disconnect()}>
          disconnect
        </button>
      )}
    </div>
  )
}
