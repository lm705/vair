import { useRef, useState } from 'react'
import { ConnService, SettingsService } from '../../bindings/vair/internal/services'
import { copyText } from '../clipboard'
import { checkExit, exitChecking, type ExitView } from '../exitcheck'
import { endReasonText } from '../reasons'
import type { ShowToast, TT } from './types'
import { useEvent, useWailsEvent } from './useEvent'

export type Connection = ReturnType<typeof useConnection>

// The connection: its state as the program reports it, the chips of the
// connection bar that measure it, and the mode the next one starts in.
export function useConnection(tt: TT, showToast: ShowToast, closeStaying: () => void, holdSetting: (patch: Record<string, any>) => void) {
  const [conn, setConn] = useState<any>(null)
  const [connPing, setConnPing] = useState<any>(null) // {st, delay} for the ping chip
  const [exit, setExit] = useState<ExitView | null>(null) // the exit IP chip
  const [selectedMode, setSelectedMode] = useState<'proxy' | 'tun'>('proxy')
  const [lastKey, setLastKey] = useState('') // the row that last connected → "last" badge
  const [copied, setCopied] = useState(false) // brief ✓ after copying the connected config
  const [reconnecting, setReconnecting] = useState(false) // from the click until the new session is up, or is not
  // Which session this is. The chips belong to it: they go with it, and an
  // answer to a check started in an earlier one is not shown for this one.
  const session = useRef({ n: 0, id: '' }).current
  // After a click on "reconnect" the old session's state still comes for a while:
  // "connected", and behind the settings.
  const old = useRef(false)
  const take = (cs: any) => {
    const up = cs?.status === 'connected'
    const id = up ? (cs.chain_raws?.length ? cs.chain_raws.join(',') : cs.conn_raw || '') + '|' + (cs.exit_raw || '') + '|' + cs.mode : ''
    if (session.id !== id) {
      session.id = id
      session.n++
      closeStaying() // "the current connection stays"
      setConnPing(null)
      setExit(null)
    }
    if (cs?.status === 'connecting' || cs?.status === 'disconnecting') old.current = false
    else if (!(up && cs.outdated && old.current)) setReconnecting(false)
    setConn(cs)
  }

  const load = useEvent(() => {
    ConnService.State().then(take)
    ConnService.LastKey().then(setLastKey)
  })
  useWailsEvent('conn_update', (e: any) => {
    const cs = e?.data?.payload
    take(cs)
    // The badge marks what a restore would bring back, which the program
    // records only once traffic has gone through. Moved on "connected"
    // alone, it landed on a configuration whose check then failed, and
    // jumped back to the real one when the window was next opened.
    if (cs?.status === 'connected' && !cs.checking) {
      if (cs.chain_keys?.length) setLastKey(cs.chain_keys[cs.chain_keys.length - 1])
      else if (cs.conn_key) setLastKey(cs.conn_key)
    }
  })

  // Another server was to take over from the one in use, and could not. It takes up
  // to a quarter of a minute to find out, and nothing else in the window says so:
  // the message waits to be read.
  useWailsEvent('conn_kept', (e: any) => {
    setReconnecting(false)
    const { name, reason } = e?.data?.payload || {}
    showToast(
      tt('Not connected') + ': ' + name + ' — ' + endReasonText(reason, tt) + '. ' + tt('The current connection stays.'),
      { label: tt('Close'), run: () => {} },
      Infinity,
    )
  })

  // The round trip through the live connection — a request across the tunnel —
  // rather than a PING of the configuration, which runs a separate engine to
  // the server (and to the first server only, for a chain).
  const rePingConn = () => {
    if (connPing?.st === 'testing_ping') return
    const n = session.n
    const say = (v: any) => {
      if (n === session.n) setConnPing(v)
    }
    say({ st: 'testing_ping' })
    ConnService.PingLive()
      .then((ms: number) => say(ms > 0 ? { st: 'ok', delay: ms } : { st: 'failed' }))
      .catch(() => say({ st: 'failed' }))
  }
  const doCheckExit = () => {
    if (conn?.status !== 'connected') return
    if (exit?.cls === 'testing') return
    // The bar's own words are English (ConnBar); a failure's reason is not.
    setExit(exitChecking((en) => en))
    const n = session.n
    checkExit(tt).then((v) => {
      if (n === session.n) setExit(v)
    })
  }

  // connect starts row idx, which shows the configuration raw, in the chosen
  // mode. A configuration that cannot be connected leaves the current
  // connection as it is, with the bar still its own, so the reason is said here.
  const connect = useEvent((idx: number, raw: string) => {
    closeStaying()
    ConnService.Connect(idx, raw, selectedMode).then((why) => {
      if (why) showToast(tt('Not connected') + ': ' + endReasonText(why, tt))
    })
  })

  // reconnect makes the same connection again, with the settings as they are now.
  const reconnect = useEvent(() => {
    if (reconnecting) return
    old.current = true
    closeStaying()
    setReconnecting(true)
    ConnService.Reconnect()
      .then((why) => {
        if (!why) return
        setReconnecting(false)
        showToast(tt('Not connected') + ': ' + endReasonText(why, tt) + '. ' + tt('The current connection stays.'), undefined, 6000)
      })
      .catch(() => setReconnecting(false))
  })

  // copyConnected puts the ACTIVE connection's config URL on the clipboard —
  // every hop (one per line) for a chain. Works even when the config's row is no
  // longer in the tab.
  const copyConnected = () => {
    if (!conn) return
    const raws: string[] =
      conn.chain_raws && conn.chain_raws.length > 0 ? [...conn.chain_raws] : conn.conn_raw ? [conn.conn_raw] : []
    if (raws.length === 0) return
    if (conn.exit_raw) raws.push(conn.exit_raw)
    copyText(raws.join('\n'))
    setCopied(true)
    setTimeout(() => setCopied(false), 1200)
    showToast(tt('Copied') + (raws.length > 1 ? ' ' + raws.length : ''))
  }

  // Choosing a mode is a decision, so it is written down. AUTO's "remember
  // last" reads it: without that, the pill said proxy and AUTO connected in TUN
  // because that was the mode of some earlier session.
  //
  // Through a setter that touches ONLY this field. Sending the whole settings
  // object — as this did — writes every other field as well, and a click before
  // the window had finished loading them sent an object full of zeroes: every
  // setting reset, and the firewall block released because the switch holding
  // it had apparently just been turned off.
  const pickMode = (m: 'proxy' | 'tun') => {
    setSelectedMode(m)
    SettingsService.SetSelectedMode(m)
    holdSetting({ selected_mode: m })
  }
  // startMode is the mode the user last chose, falling back to the mode of the
  // last session for anyone upgrading into this.
  const startMode = (s: any) => {
    if ((s?.selected_mode || s?.last_connected_mode) === 'tun') setSelectedMode('tun')
  }
  return {
    conn, connPing, exit, lastKey, copied, selectedMode, reconnecting, connect, reconnect, load,
    rePingConn, doCheckExit, copyConnected, pickMode, startMode,
  }
}
