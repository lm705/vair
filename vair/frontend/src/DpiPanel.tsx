import { useEffect, useRef, useState } from 'react'
import type { ReactNode } from 'react'
import Group, { DepPanel, Fold, needsOnNote } from './setgroup'
import Toggle from './Toggle'
import Check from './Check'
import Select from './Select'
import { t10 } from './i18n'
import { Hint, opt, whenOn, whenOff } from './hints'
import { dohAddress, isIPAddress, refusedIPv6 } from './dns'
import { callError } from './callerr'
import { SettingsService } from '../bindings/vair/internal/services'

// The DPI bypass, in full and in one place (3.0.0 — it used to be split with a
// section in Settings): the inspector's DPI tab, drawn in the blocks Settings
// and AUTO use (setgroup.tsx), so it reads like the rest of the program.
//
// Two bypasses run in one engine: one for sites, one for the VPN servers' own
// handshake. Both switches stand at the top with what each is doing, always in
// sight; below them a tab at a time — the sites (which ones, then the strategy),
// the VPN servers (a strategy for each kind: TLS, QUIC, WireGuard), and what
// the two share. The engine runs while either is on. The dpi control in the
// main window turns both off and brings back the ones that were on (core
// SetDPIPart). Everything applies at once: a running engine is restarted on
// the new choice.
//
// A dialog, so it is translated (the main window's own rows are not).

// noteText translates a note from the backend: a sentence, sometimes followed
// after a colon by the engine's own words. The sentence is translated, the rest
// shown as it came.
export function noteText(tt: (en: string) => string, note: string) {
  const i = note.indexOf(': ')
  if (i > 0) {
    const head = tt(note.slice(0, i))
    if (head !== note.slice(0, i)) return head + ': ' + tt(note.slice(i + 2))
  }
  return tt(note)
}

// The stored values of "DNS for these sites" that are a choice in the list;
// anything else is the user's own address (enginecfg BypassDoH).
const DNS_PRESETS = ['', 'quad9', 'google', 'cloudflare', 'adguard', 'direct']

// isSite: a site name among the entries a rule list takes, as the program reads
// them (internal/dpi cleanHosts): no address, no port, no expression.
const isSite = (v: string) => /^[^\s:/]+\.[^\s:/]+$/.test(v) && !isIPAddress(v)

// HostChips edits a list of site names in place: typed or pasted (several at
// once, split on spaces and commas), each shown with a × to take it out. What is
// typed is read by the program — a pasted link comes down to its site — and what
// is not a site stays in the field, named: the list used to show it as one of
// its own while the bypass left it out.
function HostChips({
  items,
  placeholder,
  onChange,
  tt,
}: {
  items: string[]
  placeholder: string
  onChange: (next: string[]) => void
  tt: (en: string) => string
}) {
  const [val, setVal] = useState('')
  const [wrong, setWrong] = useState('')
  // The list as it is when the answer comes back.
  const cur = useRef(items)
  cur.current = items
  // Entries from before this check, or from an import.
  const [bad, setBad] = useState<string[]>([])
  useEffect(() => {
    let gone = false
    if (items.length === 0) setBad([])
    else
      SettingsService.CheckRules(items).then((cs) => {
        if (!gone) setBad((cs || []).filter((c) => c.error || !isSite(c.value)).map((c) => c.entry))
      })
    return () => {
      gone = true
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [items.join('\n')])
  const add = () => {
    const parts = val.split(/[\s,;]+/).filter(Boolean)
    if (parts.length === 0) return
    SettingsService.CheckRules(parts).then((cs) => {
      const next = [...cur.current]
      const left: string[] = []
      for (const c of cs || []) {
        if (c.error || !isSite(c.value)) left.push(c.entry)
        else if (!next.includes(c.value)) next.push(c.value)
      }
      setVal(left.join(' '))
      setWrong(left.join(', '))
      if (next.length !== cur.current.length) onChange(next)
    })
  }
  return (
    <div className="dpi-chips">
      {items.map((h) => (
        <span className={'dpi-chip' + (bad.includes(h) ? ' bad' : '')} key={h} title={bad.includes(h) ? tt('Not a site name — the bypass does not use it') : undefined}>
          {h}
          <button type="button" className="dpi-chip-x" aria-label={'× ' + h} onClick={() => onChange(items.filter((x) => x !== h))}>
            ×
          </button>
        </span>
      ))}
      <input
        className="dpi-chip-in"
        value={val}
        placeholder={placeholder}
        onChange={(e) => {
          setVal(e.target.value)
          setWrong('')
        }}
        onKeyDown={(e) => {
          if (e.key === 'Enter' || e.key === ',') {
            e.preventDefault()
            add()
          } else if (e.key === 'Backspace' && !val && items.length) {
            onChange(items.slice(0, -1))
          }
        }}
        onBlur={() => !wrong && add()}
      />
      {wrong && (
        <div className="chip-err" role="alert">
          {tt('Not a site name') + ': ' + wrong}
        </div>
      )}
    </div>
  )
}

// PICK_ALL is the filter (and the picker's group) for every strategy; core
// PickAll is the same word.
const PICK_ALL = '*'

// A strategy's source, by the group the package gives it.
function groupName(id: string): string {
  return ({ flowseal: 'Flowseal', zapretgui: 'Zapret GUI', igareck: 'Igareck' } as Record<string, string>)[id] || id
}

// StrategyList is one bypass's strategies, filtered by where they come from.
// Forty strategies in one column was a list to scroll past every time; a filter
// by source keeps it to the ones being compared. The filter starts on the source
// of the strategy in use, and shows everything while a picker runs, so the one
// it is trying is never filtered out.
function StrategyList({
  items,
  current,
  running,
  trying,
  onPick,
  nameOf,
  badgeOf,
  worksOf,
  filt,
  setFilt,
  tt,
}: {
  items: any[]
  current?: string
  running: boolean
  trying?: string
  onPick: (id: string) => void
  nameOf: (it: any) => string
  badgeOf: (id: string) => ReactNode
  worksOf?: (id: string) => boolean
  // The source shown: PICK_ALL, "" for the built-in ones, or a group.
  filt: string
  setFilt: (f: string) => void
  tt: (en: string) => string
}) {
  const box = useRef<HTMLDivElement | null>(null)
  const srcs: { id: string; label: string; items: any[] }[] = [{ id: '', label: tt('Built-in'), items: items.filter((i) => !i.group) }]
  for (const it of items) {
    if (!it.group) continue
    let s = srcs.find((x) => x.id === it.group)
    if (!s) srcs.push((s = { id: it.group, label: groupName(it.group), items: [] }))
    s.items.push(it)
  }
  // One source (the UDP kinds' lists): nothing to filter by, and no filter row.
  const one = srcs.filter((s) => s.items.length > 0).length <= 1
  const eff = running || one ? PICK_ALL : filt
  const shown = eff === PICK_ALL ? srcs : srcs.filter((s) => s.id === eff)
  const setF = setFilt
  // The row in use (or being tried) in view inside the list, not the page.
  useEffect(() => {
    const el = box.current
    const row = el?.querySelector<HTMLElement>(running && trying ? '[data-id="' + trying + '"]' : '.dpi-opt.on')
    if (el && row) {
      // The list is positioned (style.css), so a row's offsetTop is from its top.
      const top = row.offsetTop
      if (top < el.scrollTop || top + row.offsetHeight > el.scrollTop + el.clientHeight)
        el.scrollTop = Math.max(0, top - el.clientHeight / 2 + row.offsetHeight / 2)
    }
  }, [eff, trying, running])
  return (
    <>
      {!one && (
        <div className="dpi-filt" role="group" aria-label={tt('Show strategies')}>
          <button type="button" className={'auto-tab-pill' + (eff === PICK_ALL ? ' active' : '')} aria-pressed={eff === PICK_ALL} disabled={running} onClick={() => setF(PICK_ALL)}>
            {tt('All')} <span className="dpi-n">{items.length}</span>
          </button>
          {srcs
            .filter((s) => s.items.length > 0)
            .map((s) => {
              const ok = worksOf ? s.items.filter((i) => worksOf(i.id)).length : 0
              return (
                <button
                  key={s.id || 'own'}
                  type="button"
                  className={'auto-tab-pill' + (eff === s.id ? ' active' : '')}
                  aria-pressed={eff === s.id}
                  disabled={running}
                  onClick={() => setF(s.id)}
                >
                  {s.label} <span className="dpi-n">{s.items.length}</span>
                  {ok > 0 && <span className="dpi-n ok">✓{ok}</span>}
                </button>
              )
            })}
        </div>
      )}
      <div className="dpi-list" role="radiogroup" aria-label={tt('Strategy')} ref={box}>
        {shown.map((s) => (
          <div key={s.id || 'own'} className="dpi-src" role="presentation">
            {eff === PICK_ALL && !one && s.items.length > 0 && <div className="dpi-src-head">{s.label}</div>}
            {s.items.map((it) => (
              <button
                type="button"
                role="radio"
                aria-checked={it.id === current}
                key={it.id}
                data-id={it.id}
                disabled={running}
                className={'dpi-opt' + (it.id === current ? ' on' : '')}
                onClick={() => it.id !== current && onPick(it.id)}
              >
                <span className={'dpi-radio' + (it.id === current ? ' on' : '')} />
                <span className="dpi-opt-name">{nameOf(it)}</span>
                {badgeOf(it.id)}
              </button>
            ))}
          </div>
        ))}
        {items.length === 0 && <span className="dpi-dim dpi-pad">{tt('No strategies installed')}</span>}
      </div>
    </>
  )
}

// What stays open between visits to the panel: the tab, each list's filter, the
// fold of the less used settings. The panel is rebuilt every time the inspector
// opens it, and coming back to a different tab than the one left read as the
// panel resetting itself.
// udp keeps the strategy of a UDP kind turned off, for when it is turned on again.
const memo: { tab: DpiTab; filt: Record<string, string>; more: boolean; udp: Record<string, string> } = {
  tab: 'sites',
  filt: {},
  more: false,
  udp: {},
}

// The kinds of VPN server, each with its own strategies: TLS and REALITY over
// TCP, QUIC and WireGuard. The UDP ones are off until turned on; their setting
// holds the strategy, "" for off.
type VpnKind = 'tls' | 'quic' | 'wireguard'
const UDP_KINDS: { kind: VpnKind; key: string; title: string }[] = [
  { kind: 'quic', key: 'dpi_vpn_quic', title: 'QUIC' },
  { kind: 'wireguard', key: 'dpi_vpn_wireguard', title: 'WireGuard' },
]
const kindOf = (v: any): VpnKind => (v?.kind === 'quic' || v?.kind === 'wireguard' ? v.kind : 'tls')
type DpiTab = 'sites' | 'vpn' | 'common'

export default function DpiPanel({
  lang,
  stg,
  apply,
  dpi,
  dpiMan,
  dpiBusy,
  dpiToggle,
  onPart,
  onUpdate,
  pick,
  onPickStart,
  onPickCancel,
  onUsePreset,
  vpnPick,
  onVPNPickStart,
  onVPNPickCancel,
  onUseVPN,
}: {
  lang: string
  stg: any
  apply: (patch: Record<string, any>) => void
  dpi: any
  dpiMan: any
  dpiBusy: boolean
  // dpiToggle: the dpi button in the main window is starting (true) or stopping
  // (false) the bypass; null when it is not what is going on.
  dpiToggle: boolean | null
  // onPart turns one bypass on or off: "sites" or "vpn".
  onPart: (part: 'sites' | 'vpn', on: boolean) => void
  onUpdate: () => Promise<string>
  // The strategy picker: its state (dpi_pick events), and what its buttons do.
  pick: any
  // onPickStart checks the strategies of one group (PICK_ALL, "", a group).
  onPickStart: (group: string) => Promise<string>
  onPickCancel: () => void
  onUsePreset: (id: string) => void
  // The same for the strategies of the VPN servers' bypass (dpi_vpn_pick events),
  // one kind of server at a time: "tls", "quic" or "wireguard".
  vpnPick: any
  onVPNPickStart: (kind: string, group: string) => Promise<string>
  onVPNPickCancel: () => void
  onUseVPN: (id: string) => void
}) {
  const tt = (en: string) => t10(lang, en)
  const name = (it: any) => it?.name?.[lang] || it?.name?.en || it?.id || ''
  const presets: any[] = dpiMan?.presets || []
  const services: any[] = dpiMan?.services || []
  const subnets: any[] = dpiMan?.subnets || []
  const chosenSubnets: string[] = stg?.dpi_subnets || []
  const setSubnet = (id: string, v: boolean) =>
    apply({ dpi_subnets: v ? [...chosenSubnets.filter((s) => s !== id), id] : chosenSubnets.filter((s) => s !== id) })
  const preset = presets.find((p) => p.id === dpi?.preset)
  const on = !!dpi?.running
  // Each bypass shows on while the engine runs with it.
  const sitesOn = on && !!dpi?.sites_on
  const vpnOn = on && !!dpi?.vpn_on

  const [tab, setTabState] = useState<DpiTab>(memo.tab)
  const setTab = (t: DpiTab) => {
    memo.tab = t
    setTabState(t)
  }
  const [more, setMoreState] = useState(memo.more)
  const setMore = (v: boolean) => {
    memo.more = v
    setMoreState(v)
  }

  // A switch flipped a moment ago: the engine takes seconds to start or stop,
  // and a switch that stayed where it was for that long looked stuck. It shows
  // the new position at once, busy, until the engine has answered and the
  // status that came back with the answer has been drawn.
  const [pend, setPend] = useState<{ part: 'sites' | 'vpn'; on: boolean } | null>(null)
  const pendDpi = useRef<any>(null)
  const sawBusy = useRef(false)
  useEffect(() => {
    if (!pend) return
    if (dpiBusy) {
      sawBusy.current = true
      return
    }
    if (sawBusy.current && dpi !== pendDpi.current) setPend(null)
  }, [pend, dpiBusy, dpi])
  useEffect(() => {
    if (!pend) return
    const t = window.setTimeout(() => setPend(null), 30000)
    return () => window.clearTimeout(t)
  }, [pend])
  const flip = (part: 'sites' | 'vpn', v: boolean) => {
    pendDpi.current = dpi
    sawBusy.current = false
    setPend({ part, on: v })
    onPart(part, v)
  }
  // The dpi button in the main window starts the halves that were on, or stops
  // both; while it does, the switches it moves show it the same way.
  const btn = !pend && dpiBusy && dpiToggle !== null
  const sitesTo = btn ? (dpiToggle ? !stg?.dpi_sites_off : false) : null
  const vpnTo = btn ? (dpiToggle ? !!stg?.dpi_vpn && !dpi?.vpn_none : false) : null
  const sitesBusy = pend?.part === 'sites' || (sitesTo !== null && sitesTo !== sitesOn)
  const vpnBusy = pend?.part === 'vpn' || (vpnTo !== null && vpnTo !== vpnOn)
  const sitesShown = pend?.part === 'sites' ? pend.on : sitesTo !== null ? sitesTo : sitesOn
  const vpnShown = pend?.part === 'vpn' ? pend.on : vpnTo !== null ? vpnTo : vpnOn

  const [updMsg, setUpdMsg] = useState('')
  const [pickMsg, setPickMsg] = useState('')
  const [pickOpen, setPickOpen] = useState(false)
  const [pickEdit, setPickEdit] = useState(false)
  // "DNS for these sites": a preset, or the user's own DoH address.
  const [dnsCustom, setDnsCustom] = useState(!DNS_PRESETS.includes(stg?.dpi_dns || ''))
  const [dnsErr, setDnsErr] = useState('')
  // Said of a stored address too: IPv6 may have been blocked after it was typed.
  const ipv6Problem = (v: string) =>
    refusedIPv6(v, stg?.ipv6_mode)
      ? tt('The server has an IPv6 address, and IPv6 is set to “Blocked”: it is not asked. Enter an IPv4 address')
      : ''
  const dnsOverIPv6 = ipv6Problem(stg?.dpi_dns || '')

  // ── the pickers ──
  // Their result is shown against each strategy in the list — which ones opened
  // the sites that do not open without the bypass — and in full, site by site,
  // under "details".
  const picking = !!pick?.running
  const vpnPicking = !!vpnPick?.running
  const locked = dpiBusy || picking || vpnPicking
  const rowOf = (id: string) => (pick?.rows || []).find((r: any) => r.preset === id)
  const blocked: number = pick?.blocked || 0
  const hasResult = !picking && !!pick?.baseline && (pick?.rows || []).length > 0
  const errWord = (e: string) =>
    ({ dns: tt('DNS'), timeout: tt('no answer'), reset: tt('cut off'), refused: tt('refused'), tls: tt('TLS'), other: tt('error') } as Record<string, string>)[e] || e
  const presetName = (id: string) => name(presets.find((p) => p.id === id)) || id
  const works = (id: string) => {
    const r = rowOf(id)
    return !!r && !r.error && blocked > 0 && r.unblocked === blocked
  }
  const badge = (id: string) => {
    if (picking && pick?.current === id) return <span className="pick-badge run">{tt('checking…')}</span>
    const r = rowOf(id)
    if (!r) return null
    if (r.error) return <span className="pick-badge bad" title={r.error}>{tt('did not start')}</span>
    if (blocked === 0) return <span className="pick-badge dim">{r.passed}/{(pick?.targets || []).length}</span>
    const all = r.unblocked === blocked
    return (
      <span className={'pick-badge ' + (all ? 'ok' : r.unblocked > 0 ? 'part' : 'bad')}>
        {all ? '✓ ' : r.unblocked > 0 ? '◐ ' : '✗ '}
        {r.unblocked}/{blocked}
        {r.avg_ms ? ' · ' + r.avg_ms + ' ' + tt('ms') : ''}
        {pick?.best === id ? ' · ' + tt('best') : ''}
      </span>
    )
  }
  const startPick = () => {
    setPickMsg('')
    setPickEdit(false)
    onPickStart(sitesFilt).then(setPickMsg)
  }
  // What the picker checks: its own choice of sets and sites, which starts as
  // the bypass's (core dpiPickChoice). null in the settings means "as the bypass".
  //
  // The sets chosen, as the settings hold them — a click shows at once. The
  // engine's own list (dpi.services) came back only after its restart, seconds
  // later: the button stayed as it was, and a second click was counted against
  // the old list. Before the user has chosen anything (null) the engine's
  // list is the bundle's defaults.
  const chosen: string[] = stg?.dpi_services ?? dpi?.services ?? []
  const ownSites: string[] = stg?.dpi_domains || []
  const pickSets: string[] = stg?.dpi_pick_sets ?? chosen
  const pickSites: string[] = stg?.dpi_pick_sites ?? ownSites
  const pickOwn = stg?.dpi_pick_sets == null && stg?.dpi_pick_sites == null
  const setPickSet = (id: string, v: boolean) =>
    apply({ dpi_pick_sets: v ? [...pickSets.filter((s) => s !== id), id] : pickSets.filter((s) => s !== id) })
  // Discord's voice is checked with Discord's set, right after it, while the
  // game filter is on (core voicePickWanted).
  const pickVoice = stg?.dpi_game_filter !== false
  const pickSummary = [
    ...services
      .filter((s) => pickSets.includes(s.id))
      .flatMap((s) => (pickVoice && s.id === 'discord' ? [name(s), tt('Discord voice')] : [name(s)])),
    ...pickSites,
  ]

  const vpnAll: any[] = dpiMan?.vpn || []
  const itemsOf = (k: VpnKind) => vpnAll.filter((v) => kindOf(v) === k)
  const vpnItems = itemsOf('tls')
  // What each list has chosen, as the settings hold it: a click shows at once,
  // also while a picker holds the engine — the engine takes the choice when the
  // check is over (it puts the bypass back with the settings as they are then).
  const presetChosen: string = stg?.dpi_preset || dpi?.preset || ''
  const vpnChosen: string = stg?.dpi_vpn_strategy || dpi?.vpn || ''
  // A UDP kind's strategy as chosen, "" while it is off; a name the package no
  // longer has stands for its first one, as in core.
  const udpChosen = (k: VpnKind) => {
    const id: string = stg?.[UDP_KINDS.find((u) => u.kind === k)!.key] || ''
    const items = itemsOf(k)
    return !id ? '' : items.some((i) => i.id === id) ? id : items[0]?.id || ''
  }
  const chosenOf = (k: VpnKind) => (k === 'tls' ? vpnChosen : udpChosen(k))
  const setUdp = (k: VpnKind, v: boolean) => {
    const key = UDP_KINDS.find((u) => u.kind === k)!.key
    const items = itemsOf(k)
    if (!v) {
      memo.udp[k] = udpChosen(k)
      apply({ [key]: '' })
    } else {
      apply({ [key]: items.some((i) => i.id === memo.udp[k]) ? memo.udp[k] : items[0]?.id || '' })
    }
  }
  // Each list's filter: the user's last choice, or the source of the one chosen.
  const groupOf = (items: any[], id: string) => items.find((i) => i.id === id)?.group || ''
  const [filts, setFilts] = useState<Record<string, string>>({ ...memo.filt })
  const filtOf = (which: string, items: any[], id: string) => filts[which] ?? groupOf(items, id)
  const setFiltOf = (which: string) => (f: string) => {
    memo.filt[which] = f
    setFilts((o) => ({ ...o, [which]: f }))
  }
  const sitesFilt = filtOf('sites', presets, presetChosen)
  const vpnFilt = filtOf('vpn', vpnItems, vpnChosen)
  // The group a picker checks, named on its button.
  // A group that holds the whole list is "all" — the UDP kinds' lists have one.
  const filtLabel = (f: string, items: any[]) => {
    const n = items.filter((i) => (i.group || '') === f).length
    return f === PICK_ALL || n === items.length ? tt('all') + ' ' + items.length : (f ? groupName(f) : tt('Built-in')) + ' ' + n
  }
  const [vpnMsg, setVpnMsg] = useState<Record<string, string>>({})
  const vpnName = (id: string) => name(vpnAll.find((v) => v.id === id)) || id
  const vRow = (id: string) => (vpnPick?.rows || []).find((r: any) => r.strategy === id)
  // The picker runs for one kind at a time; its run and result show under that
  // kind's list.
  const vpnPickKind: VpnKind = vpnPick?.kind || 'tls'
  const vHasResultOf = (k: VpnKind) => !vpnPicking && vpnPickKind === k && !!vpnPick?.baseline && (vpnPick?.rows || []).length > 0
  const vBadge = (id: string) => {
    if (vpnPicking && vpnPick?.current === id) return <span className="pick-badge run">{tt('checking…')}</span>
    const r = vRow(id)
    if (!r) return null
    if (r.error) return <span className="pick-badge bad" title={r.error}>{tt('did not start')}</span>
    return (
      <span className={'pick-badge ' + (r.revived > 0 ? 'ok' : 'dim')}>
        {r.alive}/{vpnPick?.servers || 0}
        {r.revived > 0 ? ' (+' + r.revived + ')' : ''}
        {vpnPick?.best === id ? ' · ' + tt('best') : ''}
      </span>
    )
  }
  const vFiltOf = (k: VpnKind) => (k === 'tls' ? vpnFilt : filtOf('vpn-' + k, itemsOf(k), chosenOf(k)))
  const startVPNPick = (k: VpnKind) => {
    setVpnMsg((m) => ({ ...m, [k]: '' }))
    onVPNPickStart(k, vFiltOf(k)).then((msg) => setVpnMsg((m) => ({ ...m, [k]: msg })))
  }

  // Without the group's prefix inside its own source: "Universal V13" under
  // Zapret GUI, not "Zapret GUI · Universal V13" again.
  const shortName = (it: any) => {
    const n = name(it)
    const g = it.group ? groupName(it.group) + ' · ' : ''
    return g && n.startsWith(g) ? n.slice(g.length) : n
  }

  const setService = (id: string, v: boolean) => {
    const next = v ? [...chosen.filter((s) => s !== id), id] : chosen.filter((s) => s !== id)
    apply({ dpi_services: next })
  }
  const upSince = (() => {
    if (!on || !dpi?.since) return ''
    const m = Math.max(0, Math.floor((Date.now() / 1000 - dpi.since) / 60))
    return m < 1 ? tt('less than a minute') : m < 60 ? m + ' ' + tt('min') : Math.floor(m / 60) + ' ' + tt('h') + ' ' + (m % 60) + ' ' + tt('min')
  })()

  // ── what each switch's line says ──
  const sitesLine =
    sitesBusy
      ? { cls: 'busy', text: sitesShown ? tt('Starting…') : tt('Stopping…') }
      : sitesOn
        ? { cls: 'on', text: [presetName(dpi?.preset), dpi?.routed ? tt('sites') + ': ' + dpi.routed : '', upSince].filter(Boolean).join(' · ') }
        : { cls: 'off', text: tt('Off') }
  const vpnLine =
    vpnBusy
      ? { cls: 'busy', text: vpnShown ? tt('Starting…') : tt('Stopping…') }
      : dpi?.vpn_none
        ? { cls: 'off', text: tt('The installed package has no strategies for the VPN servers.') }
        : vpnOn
          ? dpi?.vpn_targets
            ? {
                cls: 'on',
                text: [vpnName(dpi?.vpn), dpi?.vpn_quic ? 'QUIC' : '', dpi?.vpn_wireguard ? 'WireGuard' : ''].filter(Boolean).join(' + ') + ' · ' + tt('servers') + ': ' + dpi.vpn_targets,
              }
            : { cls: 'on', text: tt('It starts with the first VPN server connected or tested.') }
          : { cls: 'off', text: tt('Off') }

  const dnsLabel = (() => {
    const v = stg?.dpi_dns || ''
    return (
      ({ '': 'Quad9 DoH', google: 'Google DoH', cloudflare: 'Cloudflare DoH', adguard: 'AdGuard DoH', direct: tt('TUN Direct DNS') } as Record<string, string>)[v] ??
      v
    )
  })()
  const gameOn = stg?.dpi_game_filter !== false

  // The fallback to the VPN: which sets it has sent through the VPN, or when it
  // last found the bypass opening them all, or why it cannot check now.
  const fbVia: string[] = dpi?.fallback_via || []
  const fbSetName = (id: string) => (id === '*own' ? tt('Your own sites') : name(services.find((s) => s.id === id)) || id)
  const fbTime = dpi?.fallback_checked
    ? new Date(dpi.fallback_checked * 1000).toLocaleTimeString(lang === 'ru' ? 'ru-RU' : 'en-GB', { hour: '2-digit', minute: '2-digit' })
    : ''
  const fbLine = dpi?.fallback_note
    ? { cls: 'warn', text: tt(dpi.fallback_note) }
    : fbVia.length
      ? { cls: 'warn', text: tt('Through the VPN now') + ': ' + fbVia.map(fbSetName).join(', ') }
      : fbTime
        ? { cls: 'on', text: tt('Last check') + ' ' + fbTime + ': ' + tt('the bypass opens every chosen set.') }
        : { cls: '', text: tt('It checks while a VPN is connected and the bypass for sites is on.') }

  // One kind's picker: its run, its result, or the button that starts it. One
  // run at a time, whatever the kind.
  const vpnPickBlock = (k: VpnKind) => {
    const mine = vpnPickKind === k
    const items = itemsOf(k)
    const otherRun = vpnPicking && !mine
    return (
      <div className="modal-row dpi-stack dpi-pick" id={k === 'tls' ? 'dpi-vpn-pick' : 'dpi-vpn-pick-' + k} data-hint-owner>
        {vpnPicking && mine ? (
          <>
            <div className="pick-line">
              <span className="pick-run">
                {vpnPick.current ? tt('Checking') + ': ' + vpnName(vpnPick.current) : tt('Checking without the bypass')}
                {' · '}
                {vpnPick.step + 1} {tt('of')} {vpnPick.steps}
              </span>
              <button type="button" className="dpi-link" onClick={onVPNPickCancel}>
                {tt('Cancel')}
              </button>
            </div>
            <div className="pick-bar">
              <i style={{ width: Math.round((100 * vpnPick.step) / Math.max(1, vpnPick.steps)) + '%' }} />
            </div>
          </>
        ) : vHasResultOf(k) ? (
          <>
            <div className="pick-line pick-sum">
              {vpnPick.cancelled ? (
                <span className="dpi-dim">{tt('The check was cancelled; the result is partial.')}</span>
              ) : vpnPick.best ? (
                <span>
                  {tt('Best')}: <b>{vpnName(vpnPick.best)}</b> · {vRow(vpnPick.best)?.alive}/{vpnPick.servers}{' '}
                  {tt('servers answer')} ({tt('without the bypass')}: {vpnPick.baseline?.alive}/{vpnPick.servers})
                </span>
              ) : (
                <span className="pick-bad">
                  {tt('No strategy brought back a server here')} ({tt('without the bypass')}: {vpnPick.baseline?.alive}/
                  {vpnPick.servers})
                </span>
              )}
            </div>
            <div className="pick-line">
              {vpnPick.best && (vpnPick.best !== chosenOf(k) || !vpnOn) ? (
                <button type="button" className="btn ghost sm primary" onClick={() => onUseVPN(vpnPick.best)}>
                  {tt('Use')} «{vpnName(vpnPick.best)}»
                </button>
              ) : vpnPick.best ? (
                <span className="dpi-dim">{tt('The best one is in use.')}</span>
              ) : (
                <span />
              )}
              <span className="pick-tools">
                <button type="button" className="dpi-link" onClick={() => startVPNPick(k)} disabled={picking}>
                  {tt('check again')}
                </button>
              </span>
            </div>
          </>
        ) : (
          <div className="pick-line">
            <button
              type="button"
              className="btn ghost sm primary"
              id={k === 'tls' ? 'dpi-vpn-pick-start' : 'dpi-vpn-pick-start-' + k}
              onClick={() => startVPNPick(k)}
              disabled={picking || otherRun}
              data-hint-name
            >
              {tt('Find a strategy by ping')} · {filtLabel(vFiltOf(k), items)}
            </button>
            {picking && <span className="dpi-dim">{tt('The strategies for sites are being checked.')}</span>}
            {otherRun && <span className="dpi-dim">{tt('The strategies for other VPN servers are being checked.')}</span>}
          </div>
        )}
        {vpnMsg[k] && <div className="dpi-pop-state warn">{tt(vpnMsg[k])}</div>}
      </div>
    )
  }

  return (
    <div className="dpi-panel cardset" id="dpi-panel" data-hint-scope>
      <div className="dpi-exp" role="note">
        <span className="dpi-exp-tag">{tt('Experimental mode')}</span>
        <span>{tt('The DPI bypass mode is new and still needs testing: some of its features may not work.')}</span>
      </div>
      {/* ── The two bypasses, always in sight: a switch each and what it is doing. ── */}
      <Group title={tt('DPI bypass')} id="dpi-switches">
        <Hint en="Two bypasses run in one engine: for sites and for the VPN servers. Each has its own switch; they can be on separately or together. With both on, the handshakes with the VPN servers go to the bypass for the servers, and the rest of the traffic to the bypass for sites. The DPI button in the main window turns both off, and a second click turns back on the ones that were on. The engine is zapret2 (github.com/bol-van/zapret2)." />
        <div className={'modal-row dpi-sw' + (sitesShown ? ' on' : '')} id="dpi-sites" data-hint-owner>
          <span className="modal-row-label">
            <span className="dpi-sw-name" data-hint-name>
              {tt('Sites')}
            </span>
            <span className={'dpi-sw-st ' + sitesLine.cls}>{sitesLine.text}</span>
          </span>
          <Toggle on={sitesShown} busy={sitesBusy} off={locked} onChange={(v) => flip('sites', v)} />
        </div>
        <Hint
          en="The familiar zapret: opens the chosen sites directly, without a VPN — the engine changes the first packets of their connections so that the provider's DPI does not recognise them. It works on its own or together with the bypass for the VPN servers."
          opts={[whenOn('the chosen sites are bypassed.'), whenOff('the sites are left alone.', true)]}
        />
        <div className={'modal-row dpi-sw' + (vpnShown ? ' on' : '')} id="dpi-vpn" data-hint-owner>
          <span className="modal-row-label">
            <span className="dpi-sw-name" data-hint-name>
              {tt('VPN servers')}
            </span>
            <span className={'dpi-sw-st ' + vpnLine.cls}>{vpnLine.text}</span>
          </span>
          <Toggle on={vpnShown} busy={vpnBusy} off={locked || !!dpi?.vpn_none} onChange={(v) => flip('vpn', v)} />
        </div>
        <Hint
          en="For when the provider blocks the connection to the VPN server itself. Changes the handshake with the VPN servers Vair connects to or tests, in every mode, TUN included: for configurations over TLS or REALITY always, for QUIC and WireGuard ones when the bypass is turned on for them on the «VPN servers» tab. Works on its own or together with the bypass for sites. While it is on, PING ALL and SPEED ALL test the servers through the bypass."
          opts={[whenOn('the handshakes with the VPN servers are changed.'), whenOff('they go out unchanged.', true)]}
        />
      </Group>

      {/* The engine as a whole: a tool that blocks it, a reason it stopped, a
          change it refused, a system setting it holds. */}
      {!on && !dpiBusy && dpi?.conflict && (
        <div className="dpi-pop-state warn">
          {tt('Another DPI-bypass tool is running') + ': ' + dpi.conflict + '. ' + tt('Close it and turn the bypass on again.')}
        </div>
      )}
      {!on && !dpiBusy && !dpi?.conflict && dpi?.note && <div className="dpi-pop-state fail">{tt('Stopped') + ': ' + noteText(tt, dpi.note)}</div>}
      {on && dpi?.warn && <div className="dpi-pop-state warn">{noteText(tt, dpi.warn)}</div>}
      {on && dpi?.tcp_timestamps && (
        <div className="dpi-dim dpi-note">
          {tt('TCP timestamps are on while the bypass runs: this strategy needs them. They are turned off when the bypass stops.')}
        </div>
      )}

      {/* ── One bypass's settings at a time. ── */}
      <div className="seg-group dpi-tabs" role="tablist" aria-label={tt('DPI bypass')}>
        {(
          [
            ['sites', 'Sites'],
            ['vpn', 'VPN servers'],
            ['common', 'Common'],
          ] as [DpiTab, string][]
        ).map(([id, label]) => (
          <button
            key={id}
            type="button"
            role="tab"
            id={'dpi-tab-' + id}
            aria-selected={tab === id}
            className={'seg-btn' + (tab === id ? ' active' : '')}
            onClick={() => setTab(id)}
          >
            {tt(label)}
          </button>
        ))}
      </div>

      {tab === 'sites' && (
        <div className="dpi-pane" role="tabpanel" aria-labelledby="dpi-tab-sites">
          <Group
            title={tt('Which sites')}
            id="dpi-sets"
          >
            <Hint en="The sites the bypass works on: the ready-made sets of the installed package, and IP ranges for the strategies that work by address. Discord and YouTube are Vair's sets; Instagram / Facebook, X, Telegram, WhatsApp, Signal, LinkedIn, Rutracker and TikTok are Zapret GUI's lists (loop-uh, MIT). With a VPN connected these sites go around it in both modes, PROXY and TUN, and the bypass acts on them; with Discord chosen, so does the voice of the Discord app. Route changes take effect after a reconnect." />
            <div className="modal-row dpi-stack">
              <div className="auto-tabs-wrap" role="group" aria-label={tt('Which sites')}>
                {services.map((s) => (
                  <button
                    key={s.id}
                    type="button"
                    className={'auto-tab-pill' + (chosen.includes(s.id) ? ' active' : '')}
                    aria-pressed={chosen.includes(s.id)}
                    onClick={() => setService(s.id, !chosen.includes(s.id))}
                  >
                    {name(s)}
                  </button>
                ))}
                {/* IP sets: for the strategies' profiles that select by address.
                    Whole networks rather than sites, so they are off until turned on. */}
                {subnets.map((s) => (
                  <button
                    key={'net-' + s.id}
                    type="button"
                    className={'auto-tab-pill' + (chosenSubnets.includes(s.id) ? ' active' : '')}
                    aria-pressed={chosenSubnets.includes(s.id)}
                    onClick={() => setSubnet(s.id, !chosenSubnets.includes(s.id))}
                  >
                    {name(s)}
                  </button>
                ))}
              </div>
            </div>
            <div className="modal-row dpi-stack">
              <span className="modal-row-label">{tt('Your own sites')}</span>
              <HostChips items={ownSites} placeholder={tt('domain — press Enter')} onChange={(next) => apply({ dpi_domains: next })} tt={tt} />
            </div>
            <Hint en="Domains of sites that are not in the sets. Subdomains are included: example.com is enough. Type or paste the domains and press Enter." />
          </Group>

          <Group title={tt('Strategy')} id="dpi-strategy">
            <Hint
              en="The set of techniques the engine uses to get past the DPI. Which one works depends on the provider: if a site does not open, choose another one or use the picker below."
              opts={[
                opt('Auto (picks per site)', "cycles through five strategies (zapret2's circular orchestrator): each site starts on the first and moves to the next when a connection to it fails.", true),
                opt('General', "zapret2's standard TLS strategy (github.com/bol-van/zapret2), unchanged."),
                opt('General (seqovl)', "Vair's variant of General: the segment sent out of order overlaps one byte of the one before it (seqovl)."),
                opt('Split (no fake)', "Vair's: the TLS ClientHello is cut at the site's name with a one-byte overlap; no fake packets are sent."),
                opt('Flowseal', "the strategies of Flowseal's zapret-discord-youtube (github.com/Flowseal/zapret-discord-youtube, MIT), carried over to zapret2."),
                opt('Zapret GUI', "the strategies of Zapret GUI (loop-uh, © censorliber, MIT), with Zapret GUI's own site lists for each chosen set. Zapret GUI's own Lua is not used: what these strategies need is built into Vair."),
              ]}
            />
            <div className="modal-row dpi-stack">
              <StrategyList
                items={presets}
                current={presetChosen}
                running={picking}
                trying={pick?.current}
                onPick={(id) => apply({ dpi_preset: id })}
                nameOf={shortName}
                badgeOf={badge}
                worksOf={hasResult ? works : undefined}
                filt={sitesFilt}
                setFilt={setFiltOf('sites')}
                tt={tt}
              />
            </div>
            {/* The picker: tries every strategy on the sites it is given and says
                which work. What it checks is its own choice, shown and changed here. */}
            <div className="modal-row dpi-stack dpi-pick" id="dpi-pick" data-hint-owner>
              {picking ? (
                <>
                  <div className="pick-line">
                    <span className="pick-run">
                      {pick.current ? tt('Checking') + ': ' + presetName(pick.current) : tt('Checking without the bypass')}
                      {' · '}
                      {pick.step + 1} {tt('of')} {pick.steps}
                    </span>
                    <button type="button" className="dpi-link" onClick={onPickCancel}>
                      {tt('Cancel')}
                    </button>
                  </div>
                  <div className="pick-bar">
                    <i style={{ width: Math.round((100 * pick.step) / Math.max(1, pick.steps)) + '%' }} />
                  </div>
                </>
              ) : hasResult ? (
                <>
                  <div className="pick-line pick-sum">
                    {pick.cancelled ? (
                      <span className="dpi-dim">{tt('The check was cancelled; the result is partial.')}</span>
                    ) : pick.error ? (
                      <span className="dpi-dim">{tt('The result is partial.')}</span>
                    ) : blocked === 0 ? (
                      <span>{tt('Without the bypass every checked site opens here — there is nothing to choose between.')}</span>
                    ) : (pick.working || []).length > 0 ? (
                      <span>
                        {tt('Work')}: <b>{pick.working.map(presetName).join(', ')}</b>
                      </span>
                    ) : pick.best ? (
                      <span>
                        {tt('None opened every blocked site. Best')}: <b>{presetName(pick.best)}</b>
                      </span>
                    ) : (
                      <span className="pick-bad">{tt('No strategy opened the blocked sites on this network.')}</span>
                    )}
                  </div>
                  <div className="pick-line">
                    {pick.best && (pick.best !== presetChosen || !sitesOn) ? (
                      <button type="button" className="btn ghost sm primary" onClick={() => onUsePreset(pick.best)}>
                        {tt('Use')} «{presetName(pick.best)}»
                      </button>
                    ) : pick.best ? (
                      <span className="dpi-dim">{tt('The best one is in use.')}</span>
                    ) : (
                      <span />
                    )}
                    <span className="pick-tools">
                      <button type="button" className="dpi-link" onClick={() => setPickOpen((v) => !v)}>
                        {pickOpen ? tt('hide details') : tt('details')}
                      </button>
                      <button type="button" className="dpi-link" onClick={startPick}>
                        {tt('check again')}
                      </button>
                    </span>
                  </div>
                  {pickOpen && (
                    <div className="pick-grid">
                      {(pick.targets || []).map((t: any, i: number) => (
                        <div className="pick-site" key={t.host}>
                          <div className="pick-host">{t.kind === 'voice' ? tt('Discord voice') : t.host}</div>
                          <div className="pick-cells">
                            {[{ preset: '', ...(pick.baseline || {}) }, ...(pick.rows || [])].map((r: any) => {
                              const p = r.probes?.[i]
                              const label = r.preset ? presetName(r.preset) : tt('without bypass')
                              if (r.error)
                                return (
                                  <span key={r.preset} className="pick-cell dim">
                                    {label}: —
                                  </span>
                                )
                              if (!p) return null
                              return (
                                <span key={r.preset || 'base'} className={'pick-cell ' + (p.ok ? 'ok' : 'bad')}>
                                  {label}: {p.ok ? '✓ ' + p.ms + ' ' + tt('ms') : '✗ ' + errWord(p.err)}
                                </span>
                              )
                            })}
                          </div>
                        </div>
                      ))}
                    </div>
                  )}
                </>
              ) : (
                <div className="pick-line">
                  <button type="button" className="btn ghost sm primary" id="dpi-pick-start" onClick={startPick} disabled={vpnPicking} data-hint-name>
                    {tt('Find a working strategy')} · {filtLabel(sitesFilt, presets)}
                  </button>
                  {vpnPicking && <span className="dpi-dim">{tt('The strategies for the VPN servers are being checked.')}</span>}
                </div>
              )}
              {!picking && (
                <div className="pick-choice">
                  <div className="pick-line">
                    <span className="dpi-dim">
                      {tt('Checked on')}: {pickSummary.length ? pickSummary.join(', ') : tt('nothing chosen')}
                    </span>
                    <button type="button" className="dpi-link" id="dpi-pick-edit" onClick={() => setPickEdit((v) => !v)}>
                      {pickEdit ? tt('done') : tt('change')}
                    </button>
                  </div>
                  {pickEdit && (
                    <div className="pick-edit">
                      {services.map((s) => (
                        <Check
                          key={s.id}
                          checked={pickSets.includes(s.id)}
                          onChange={(v) => setPickSet(s.id, v)}
                          label={
                            <>
                              {name(s)}
                              {(s.check || []).length > 0 && (
                                <span className="dpi-dim">
                                  {' · '}
                                  {(s.check || []).map((u: string) => u.replace(/^https:\/\//, '').replace(/\/$/, '')).join(', ')}
                                </span>
                              )}
                            </>
                          }
                        />
                      ))}
                      <div className="dpi-dim dpi-note">{tt('Sites to check — any, also ones the bypass is not used for:')}</div>
                      <HostChips items={pickSites} placeholder={tt('domain — press Enter')} onChange={(next) => apply({ dpi_pick_sites: next })} tt={tt} />
                      {!pickOwn && (
                        <button type="button" className="dpi-link" onClick={() => apply({ dpi_pick_sets: null, dpi_pick_sites: null })}>
                          {tt('the same as the bypass')}
                        </button>
                      )}
                    </div>
                  )}
                </div>
              )}
              {!picking && pick?.error && (
                <div className="dpi-pop-state warn">{tt('The check was stopped') + ': ' + tt(pick.error)}</div>
              )}
              {pickMsg && <div className="dpi-pop-state warn">{tt(pickMsg)}</div>}
            </div>
            {!picking && !hasResult && (
              <Hint en="Opens the test sites first without the bypass, then with each strategy of the group shown in the list above, and shows which strategies open them. With Discord among the checked sets and the game filter on, Discord voice is checked too: whether its voice servers answer the first packet of a voice connection. It takes a few minutes. Disconnect a VPN in TUN mode first: the sites are opened directly, as the bypass opens them. What is checked is set apart, under «change»: the sets, and any sites, also ones the bypass is not used for." />
            )}
          </Group>

          <Group
            title={tt('Backup route through the VPN')}
            id="dpi-fallback"
          >
            <div className="modal-row" id="dpi-fallback-row">
              <span className="modal-row-label">{tt('Send the sets the bypass does not open through the VPN')}</span>
              <Toggle on={!!stg?.dpi_fallback} onChange={(v) => apply({ dpi_fallback: v })} />
            </div>
            <Hint
              en="While a VPN is connected, Vair checks every few minutes whether the bypass opens the chosen sets of sites. If a set does not open two checks in a row, its sites go through the VPN. Once the bypass opens them again two checks in a row, they go back to the bypass; after each repeated failure it takes more checks, up to sixteen. If the bypass itself stops working, all its sites go through the VPN. Each such switch reconnects the VPN. With a chain, or with AUTO on, Vair does not reconnect by itself: the connection bar offers to reconnect."
              opts={[whenOn('sets the bypass does not open go through the VPN.'), whenOff('the sets always go through the bypass, whether it opens them or not.', true)]}
            />
            {stg?.dpi_fallback && <div className={'dpi-pop-state dpi-note ' + fbLine.cls}>{fbLine.text}</div>}
          </Group>

          {/* The settings changed rarely, folded, with their values on the fold. */}
          <Fold
            title={tt('More')}
            open={more}
            onToggle={setMore}
            after={
              !more && <span className="dpi-fold-val">{[dnsLabel, preset?.game ? tt('Game filter') + ': ' + (gameOn ? tt('on') : tt('off')) : ''].filter(Boolean).join(' · ')}</span>
            }
          />
          {more && (
            <Group id="dpi-more">
              <div className="modal-row dpi-stack">
                <span className="modal-row-label">{tt('DNS for these sites')}</span>
                <Select
                  className="modal-input dpi-select"
                  value={dnsCustom ? '__custom' : stg?.dpi_dns === 'quad9' ? '' : stg?.dpi_dns || ''}
                  onChange={(e) => {
                    if (e.target.value === '__custom') {
                      setDnsCustom(true)
                      return
                    }
                    setDnsCustom(false)
                    setDnsErr('')
                    apply({ dpi_dns: e.target.value })
                  }}
                >
                  <option value="">{tt('Quad9 DoH · 9.9.9.9 (default)')}</option>
                  <option value="google">{tt('Google DoH · 8.8.8.8')}</option>
                  <option value="cloudflare">{tt('Cloudflare DoH · 1.1.1.1')}</option>
                  <option value="adguard">{tt('AdGuard DoH · 94.140.14.14')}</option>
                  <option value="direct">{tt('TUN Direct DNS')}</option>
                  <option value="__custom">{tt('Own address…')}</option>
                </Select>
                {dnsCustom && (
                  <input
                    className="modal-input dpi-select"
                    placeholder="9.9.9.9 · https://IP/dns-query"
                    defaultValue={DNS_PRESETS.includes(stg?.dpi_dns || '') ? '' : stg?.dpi_dns || ''}
                    onBlur={(e) => {
                      const v = e.target.value.trim()
                      if (!v) {
                        // Back to the list: to the default, or to what was
                        // chosen there when no address of the user's was stored.
                        setDnsCustom(false)
                        setDnsErr('')
                        if (!DNS_PRESETS.includes(stg?.dpi_dns || '')) apply({ dpi_dns: '' })
                        return
                      }
                      if (!dohAddress(v)) {
                        setDnsErr(tt('Enter an IP address or an https address with an IP'))
                        return
                      }
                      if (ipv6Problem(v)) {
                        setDnsErr(ipv6Problem(v))
                        return
                      }
                      setDnsErr('')
                      apply({ dpi_dns: v })
                    }}
                  />
                )}
                {(dnsErr || dnsOverIPv6) && <div className="dpi-pop-state warn">{dnsErr || dnsOverIPv6}</div>}
              </div>
              <Hint
                en="Which DNS server resolves these sites while they go around the tunnel in TUN mode, or around the proxy with PROXY Kill-switch on. Over DoH the answer comes encrypted, and the provider cannot replace it with its block page. The VPN connection does not depend on this choice: if the server does not answer, only these sites do not open."
                opts={[
                  opt('Quad9 DoH · 9.9.9.9', 'a non-profit service from Switzerland; the same one Bootstrap DNS uses.', true),
                  opt('Google DoH · 8.8.8.8', 'the DoH server of Google, by IP address.'),
                  opt('Cloudflare DoH · 1.1.1.1', 'the DoH server of Cloudflare, by IP address; slowed down in Russia at times.'),
                  opt('AdGuard DoH · 94.140.14.14', 'the DoH server of AdGuard, by IP address; also blocks ads and trackers.'),
                  opt('TUN Direct DNS', 'the server set in «TUN Direct DNS», as for the other sites that go around the tunnel.'),
                  opt('Own address…', 'your own DoH server: an IP address or an https address with an IP (https://IP/path). A domain name cannot stand in for the IP: it would have to be resolved through another DNS first.'),
                ]}
              />
              {preset?.game && (
                <>
                  <div className="modal-row">
                    <span className="modal-row-label">{tt('Game filter')}</span>
                    <Toggle on={gameOn} onChange={(v) => apply({ dpi_game_filter: v })} />
                  </div>
                  <Hint
                    en="Turns on the strategy's rules for voice traffic: Discord voice chats and STUN (calls) over UDP. These packets carry no site name, so the rules apply to such traffic whatever sites are chosen."
                    opts={[whenOn('voice traffic is handled along with the sites.', true), whenOff('voice traffic is left alone.')]}
                  />
                </>
              )}
            </Group>
          )}
        </div>
      )}

      {tab === 'vpn' && (
        <div className="dpi-pane" role="tabpanel" aria-labelledby="dpi-tab-vpn">
          <Group title={tt('TLS and REALITY')} id="dpi-vpn-strategy">
            <Hint
              en="How the TLS handshake with the VPN server is changed, for configurations over TLS or REALITY. Which strategy works depends on the provider; the picker by ping below tries each on the configurations of the open tab."
              opts={[
                opt('Auto (picks per server)', "cycles through five strategies (zapret2's circular orchestrator): General, Split and Igareck's Golden 23, 6 and 26. Each server starts on the first and moves to the next when a handshake with it fails.", true),
                opt('General', 'the site strategy of the same name, on the handshake with the server.'),
                opt('Split (no fake)', 'the site strategy of the same name, on the handshake with the server.'),
                opt('Igareck', 'the Golden strategies of Igareck AntiDPI (github.com/igareck/anti-dpi-for-russia, © Igor Krauch, GPL-3.0).'),
              ]}
            />
            {dpi?.vpn_none ? (
              <div className="modal-row">
                <span className="dpi-dim">{tt('The installed package has no strategies for the VPN servers.')}</span>
              </div>
            ) : (
              <>
                <div className="modal-row dpi-stack">
                  <StrategyList
                    items={vpnItems}
                    current={vpnChosen}
                    running={vpnPicking && vpnPickKind === 'tls'}
                    trying={vpnPick?.current}
                    onPick={(id) => apply({ dpi_vpn_strategy: id })}
                    nameOf={shortName}
                    badgeOf={vBadge}
                    filt={vpnFilt}
                    setFilt={setFiltOf('vpn')}
                    tt={tt}
                  />
                </div>
                {vpnPickBlock('tls')}
                {!(vpnPicking && vpnPickKind === 'tls') && !vHasResultOf('tls') && (
                  <Hint en="Pings up to 30 configurations of the open tab (over TLS or REALITY), first without the bypass, then with each strategy of the group shown in the list above, and shows how many servers answer. It takes several minutes; the current connection can stay up." />
                )}
              </>
            )}
          </Group>

          {UDP_KINDS.map(({ kind: k, key, title }) => {
            const items = itemsOf(k)
            const cur = udpChosen(k)
            const quic = k === 'quic'
            const label = quic ? 'Bypass for QUIC servers' : 'Bypass for WireGuard servers'
            return (
              <Group title={title} id={'dpi-vpn-' + k} key={k}>
                <div className="modal-row" data-hint-owner>
                  <span className="modal-row-label" data-hint-name>
                    {tt(label)}
                  </span>
                  <Toggle on={!!cur} off={locked || items.length === 0} onChange={(v) => setUdp(k, v)} />
                </div>
                {quic ? (
                  <Hint
                    en="For configurations over QUIC — Hysteria, Hysteria2, TUIC, XHTTP over HTTP/3: the engine changes the first packet of the connection to the server, its QUIC Initial; the data of the tunnel goes out unchanged. Hysteria2 with salamander obfuscation, and Hysteria with obfuscation or over anything but plain UDP, are left alone: their first packet is not a QUIC Initial. It works while the bypass for the VPN servers is on."
                    opts={[whenOn('the first packets of the QUIC servers are changed.'), whenOff('they go out unchanged.', true)]}
                  />
                ) : (
                  <Hint
                    en="For WireGuard configurations, WARP included: the engine changes the handshake initiation, the first packet of the connection to the server; the data of the tunnel goes out unchanged. It works while the bypass for the VPN servers is on."
                    opts={[whenOn('the handshakes with the WireGuard servers are changed.'), whenOff('they go out unchanged.', true)]}
                  />
                )}
                {items.length === 0 ? (
                  <div className="modal-row">
                    <span className="dpi-dim">
                      {tt(quic ? 'The installed package has no strategies for QUIC servers.' : 'The installed package has no strategies for WireGuard servers.')}
                    </span>
                  </div>
                ) : (
                  <DepPanel off={!cur} note={needsOnNote(tt, lang, tt(label))}>
                    <div className="modal-row dpi-stack">
                      <StrategyList
                        items={items}
                        current={cur}
                        running={vpnPicking && vpnPickKind === k}
                        trying={vpnPick?.current}
                        onPick={(id) => apply({ [key]: id })}
                        nameOf={shortName}
                        badgeOf={vBadge}
                        filt={vFiltOf(k)}
                        setFilt={setFiltOf('vpn-' + k)}
                        tt={tt}
                      />
                    </div>
                    {quic ? (
                      <Hint
                        en="How the first packet of the connection is changed. Which strategy works depends on the provider; the picker by ping below tries each one."
                        opts={[
                          opt('General', 'six fake QUIC Initials for www.google.com before the real one (Flowseal).', true),
                          opt('Google ×11', 'the same with eleven fakes (Flowseal).'),
                          opt('Empty fakes', "ten fakes of zeros, zapret2's own (Flowseal)."),
                          opt('Fake + IP fragments', 'three fakes, then the real packet in two IP fragments (Zapret GUI).'),
                          opt('IP fragments (no fake)', 'the real packet in two IP fragments, with no fakes (Zapret GUI).'),
                        ]}
                      />
                    ) : (
                      <Hint
                        en="How the handshake is changed. Which strategy works depends on the provider; the picker by ping below tries each one."
                        opts={[
                          opt('General', 'twelve packets of 64 zero bytes before the handshake (Flowseal).', true),
                          opt('Zeros ×5', 'the same with five packets (Flowseal).'),
                          opt('As QUIC (google.com)', 'twelve fake QUIC Initials for www.google.com before the handshake (Flowseal).'),
                          opt('IP fragments (no fake)', 'the handshake in two IP fragments, with no fakes (Zapret GUI).'),
                        ]}
                      />
                    )}
                    {vpnPickBlock(k)}
                    {!(vpnPicking && vpnPickKind === k) &&
                      !vHasResultOf(k) &&
                      (quic ? (
                        <Hint en="Pings up to 15 QUIC configurations of the open tab, first without the bypass, then with each strategy in the list above, and shows how many servers answer. It takes several minutes; the current connection can stay up." />
                      ) : (
                        <Hint en="Pings up to 15 WireGuard configurations of the open tab, first without the bypass, then with each strategy in the list above, and shows how many servers answer. It takes several minutes; the current connection can stay up." />
                      ))}
                  </DepPanel>
                )}
              </Group>
            )
          })}
        </div>
      )}

      {tab === 'common' && (
        <div className="dpi-pane" role="tabpanel" aria-labelledby="dpi-tab-common">
          <Group id="dpi-common">
            <div className="modal-row">
              <span className="modal-row-label">{tt('Start the DPI bypass with Vair')}</span>
              <Toggle on={!!stg?.dpi_start_with_app} onChange={(v) => apply({ dpi_start_with_app: v })} />
            </div>
            <Hint
              en="Turns the bypasses that were on back on at every launch of Vair, with no connection to a server."
              opts={[whenOn('the bypasses that were on start with Vair.'), whenOff('the bypass waits to be turned on.', true)]}
            />
            <div className="modal-row">
              <span className="modal-row-label">
                {tt('Strategies and lists')}: {dpi?.bundle_version || dpiMan?.version || '—'}
              </span>
              <button
                type="button"
                className="dpi-link"
                onClick={() => {
                  setUpdMsg(tt('Checking…'))
                  onUpdate().then(setUpdMsg, (e) => setUpdMsg(callError(e)))
                }}
              >
                {tt('check for updates')}
              </button>
            </div>
            <Hint en="The package of strategies and site lists. It is updated apart from Vair and signed: the Vair service checks the signature before installing it." />
            {updMsg && (
              <div className="modal-row row-cont">
                <span className="dpi-pop-msg">{updMsg}</span>
              </div>
            )}
          </Group>
        </div>
      )}

      <div className="dpi-dim dpi-note">{on ? tt('changes apply at once') : tt('applies when turned on')}</div>
    </div>
  )
}
