import { useState } from 'react'
import { DPIService } from '../../bindings/vair/internal/services'
import { callError } from '../callerr'
import type { ShowToast, TT } from './types'
import { useEvent, useWailsEvent } from './useEvent'

export type Dpi = ReturnType<typeof useDpi>

// The DPI bypass behind the header's button, the connection bar's chip and the
// panel. A failed start (no sets, a conflicting tool, the helper down) comes
// back as an error — shown as a toast — and the state is read again so the
// controls reflect what happened rather than what was asked. The state also
// arrives unasked, as dpi_update, whenever it changes on its own: an engine
// that stopped, a start at launch that finished after the window had loaded.
export function useDpi(tt: TT, showToast: ShowToast) {
  // Running, the preset it runs, and a conflicting tool if one blocks it.
  const [dpi, setDpi] = useState<any>({ running: false })

  // What the installed sets offer (preset and set names), and whether a start
  // or stop is under way — the engine takes a few seconds to say it is up.
  const [man, setMan] = useState<any>({})
  const [busy, setBusy] = useState(false)
  // The dpi button's own action while it runs: true starting, false stopping.
  const [toggling, setToggling] = useState<boolean | null>(null)
  // The preset picker's progress and last result (dpi_pick events).
  const [pick, setPick] = useState<any>({})
  // The same for the VPN servers' strategies (dpi_vpn_pick events).
  const [vpnPick, setVPNPick] = useState<any>({})

  const refresh = () => {
    DPIService.Status().then(setDpi).catch(() => {})
    DPIService.Manifest().then(setMan).catch(() => {})
  }
  const toggle = () => {
    if (busy) return
    setBusy(true)
    // What the dpi button is doing, for the panel's switches: starting the
    // halves that were on, or stopping both (see DpiPanel).
    setToggling(!dpi?.running)
    DPIService.SetEnabled(!dpi?.running)
      .catch((e: any) => showToast(tt(callError(e))))
      .finally(() => {
        setBusy(false)
        setToggling(null)
        refresh()
      })
  }
  // One of the two bypasses, from its switch in the DPI panel.
  const setPart = (part: 'sites' | 'vpn', on: boolean) => {
    if (busy) return
    setBusy(true)
    DPIService.SetPart(part, on)
      .catch((e: any) => showToast(tt(callError(e))))
      .finally(() => {
        setBusy(false)
        refresh()
      })
  }
  // The preset picker. Starting returns at once; progress arrives as dpi_pick
  // events. What it says back is "" or why it would not start.
  const startPick = (group: string): Promise<string> =>
    DPIService.StartPick(group)
      .then(() => '')
      .catch((e: any) => callError(e))
  const startVPNPick = (kind: string, group: string): Promise<string> =>
    DPIService.StartVPNPick(kind, group)
      .then(() => '')
      .catch((e: any) => callError(e))
  const chooseVPN = (id: string) => {
    setBusy(true)
    DPIService.UseVPNStrategy(id)
      .catch((e: any) => showToast(tt(callError(e))))
      .finally(() => {
        setBusy(false)
        refresh()
      })
  }
  const choosePreset = (id: string) => {
    setBusy(true)
    DPIService.UsePreset(id)
      .catch((e: any) => showToast(tt(callError(e))))
      .finally(() => {
        setBusy(false)
        refresh()
      })
  }
  // "Check for updates" of the sets; the answer is one line for the panel.
  const updateSets = (): Promise<string> =>
    DPIService.UpdateBundle()
      .then((r: any) => {
        refresh()
        return r?.updated ? tt('Updated to') + ' ' + r.version : tt('Already up to date')
      })
      .catch((e: any) => tt(callError(e)))
  const load = useEvent(() => {
    refresh()
    DPIService.PickStatus().then(setPick).catch(() => {})
    DPIService.VPNPickStatus().then(setVPNPick).catch(() => {})
  })

  // The bypass changed state — turned on or off here or from another window,
  // restarted on new settings, or stopped on its own. The sets may have
  // changed with it (an update), so their names are read again.
  useWailsEvent('dpi_update', (e: any) => {
    const p = e?.data?.payload
    if (p) setDpi(p)
    DPIService.Manifest().then(setMan).catch(() => {})
  })
  useWailsEvent('dpi_pick', (e: any) => {
    const p = e?.data?.payload
    if (p) setPick(p)
  })
  useWailsEvent('dpi_vpn_pick', (e: any) => {
    const p = e?.data?.payload
    if (p) setVPNPick(p)
  })

  const presetName = (man?.presets || []).find((p: any) => p.id === dpi?.preset)?.name?.en || dpi?.preset || ''
  const vpnNameOf = (id: string) => (man?.vpn || []).find((v: any) => v.id === id)?.name?.en || id
  // The strategy for the TLS servers, then QUIC's and WireGuard's when chosen;
  // the chip keeps to the first, the titles say all.
  const vpnName = [
    dpi?.vpn ? vpnNameOf(dpi.vpn) : '',
    dpi?.vpn_quic ? 'QUIC: ' + vpnNameOf(dpi.vpn_quic) : '',
    dpi?.vpn_wireguard ? 'WireGuard: ' + vpnNameOf(dpi.vpn_wireguard) : '',
  ]
    .filter(Boolean)
    .join(', ')
  // PING ALL and SPEED ALL go through the VPN servers' bypass while it runs, so
  // a server that answers may answer only thanks to it. Main window: English.
  const vpnBypassTitle = dpi?.running && dpi?.vpn ? 'Tests go through the DPI bypass for VPN servers (' + vpnName + ')' : undefined

  return {
    dpi, man, busy, toggling, pick, vpnPick, presetName, vpnName, vpnNameOf, vpnBypassTitle,
    load, toggle, setPart, startPick, startVPNPick, chooseVPN, choosePreset, updateSets,
  }
}
