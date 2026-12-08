// ThemeEditor is Settings → Appearance → Colours: over the base on screen
// (dark or light, each with its own choice), a background — a ready one or
// worked out of a colour of the user's — then a colour theme, in colour or
// mono, and a colour for each role, picked from a few that read well on that
// base or the user's own. A colour theme never touches the background. A role
// is one colour for everything that means it (theme.ts): PROXY's colour is its
// mode button, its connection bar and its connected row. Each colour says how
// it reads against the panels (the WCAG contrast ratio). A role's own colour
// wins over the theme's, and ↺ goes back to the theme's. Protocols,
// transports and security can also be one colour per mark, as the base has
// them. The roles are the fine tuning, in groups that open on a click. A
// change shows at once; a colour dragged in the picker is written a moment
// after the hand stops.
import { useEffect, useRef, useState } from 'react'
import Select from './Select'
import { MULTI, MULTI_ROLES, PRESETS, ROLES, ROLE_GROUPS, SURFACES, SWATCHES, applyAppearance, contrast, customSurface, multiColours, normalizeAppearance, ownColour, panelOf, themeColour, validHex, type Appearance, type Base, type Preset } from './theme'

export default function ThemeEditor({ stg, apply, tt }: { stg: any; apply: (patch: Record<string, any>) => void; tt: (en: string) => string }) {
  const base: Base = stg?.theme === 'light' ? 'light' : 'dark'
  const saved: Appearance = normalizeAppearance(base, stg?.appearance?.[base])
  const [draft, setDraft] = useState<Appearance | null>(null)
  // The groups of roles are the fine tuning: closed until asked for.
  const [openGroups, setOpenGroups] = useState<Set<string>>(new Set())
  const toggleGroup = (g: string) =>
    setOpenGroups((prev) => {
      const n = new Set(prev)
      if (n.has(g)) n.delete(g)
      else n.add(g)
      return n
    })
  const cur: Appearance = draft ?? saved

  // A write waits while the picker is dragged; the latest of what it needs is
  // read when it runs.
  const live = useRef({ stg, apply, base })
  live.current = { stg, apply, base }
  const pending = useRef<Appearance | null>(null)
  const timer = useRef(0)
  const flush = () => {
    if (timer.current) window.clearTimeout(timer.current)
    timer.current = 0
    const next = pending.current
    pending.current = null
    if (!next) return
    const { stg: s, apply: ap, base: b } = live.current
    ap({ appearance: { ...(s?.appearance || {}), [b]: next } })
    setDraft(null)
  }
  // Closing Settings in the middle of a drag writes it.
  useEffect(() => () => flush(), [])
  useEffect(() => {
    pending.current = null
    setDraft(null)
  }, [base])

  const write = (next: Appearance, later = false) => {
    pending.current = next
    setDraft(next)
    applyAppearance(base, next)
    if (timer.current) window.clearTimeout(timer.current)
    timer.current = later ? window.setTimeout(flush, 350) : 0
    if (!later) flush()
  }
  const setPreset = (id: string) => write({ ...cur, preset: id === 'vair' ? undefined : id })
  const setSurface = (id: string) => write({ ...cur, surface: id === 'vair' ? undefined : id, bg: undefined })
  // The user's own background is kept as the window colour it works out to,
  // so the native window paints the same colour (core/theme.go).
  const setBg = (hex: string) => write({ ...cur, surface: undefined, bg: customSurface(base, hex).vars.bg }, true)
  const setRole = (role: string, hex: string, later = false) => {
    const colors = { ...(cur.colors || {}) }
    if (hex) colors[role] = hex
    else delete colors[role]
    write({ ...cur, colors }, later)
  }
  const changed = !!cur.preset || !!cur.surface || !!cur.bg || Object.keys(cur.colors || {}).length > 0
  const panel = panelOf(base, cur)
  const presetNow = cur.preset || 'vair'
  const surfaceNow = cur.bg ? '' : cur.surface || 'vair'
  const ownBg = cur.bg && validHex(cur.bg) ? customSurface(base, cur.bg) : null
  const card = (key: string, on: boolean, swatch: string[], name: string, pick: () => void) => (
    <button key={key} type="button" role="radio" aria-checked={on} className={'te-preset' + (on ? ' on' : '')} onClick={pick}>
      <span className="te-preset-sw">
        {swatch.map((c, i) => (
          <span key={i} style={{ background: c }} />
        ))}
      </span>
      <span className="te-preset-name">{tt(name)}</span>
    </button>
  )
  const themes = (kind: Preset['kind'], title: string) => (
    <>
      <div className="te-gname">{tt(title)}</div>
      <div className="te-presets" role="radiogroup" aria-label={tt(title)}>
        {PRESETS[base]
          .filter((p) => p.kind === kind)
          .map((p) => card(p.id, presetNow === p.id, p.swatch, p.en, () => setPreset(p.id)))}
      </div>
    </>
  )

  return (
    <div className="te">
      <div className="modal-row">
        <span className="modal-row-label">{tt('Base')}</span>
        <Select className="modal-input" value={base} onChange={(e) => apply({ theme: e.target.value })}>
          <option value="dark">{tt('Dark')}</option>
          <option value="light">{tt('Light')}</option>
        </Select>
      </div>

      <div className="te-gname">{tt('Background')}</div>
      <div className="te-presets" role="radiogroup" aria-label={tt('Background')}>
        {SURFACES[base].map((x) => card(x.id, surfaceNow === x.id, x.swatch, x.en, () => setSurface(x.id)))}
        <label className={'te-preset te-own' + (ownBg ? ' on' : '')} title={tt('Your own colour')}>
          <span className="te-preset-sw">
            {ownBg ? ownBg.swatch.map((c, i) => <span key={i} style={{ background: c }} />) : <span className="te-own-plus">+</span>}
          </span>
          <span className="te-preset-name">{tt('Your own colour')}</span>
          <input
            type="color"
            value={ownBg ? ownBg.vars.bg : base === 'dark' ? '#16161a' : '#f4f4f5'}
            aria-label={tt('Your own colour')}
            onChange={(e) => setBg(e.target.value.toLowerCase())}
          />
        </label>
      </div>

      {themes('colour', 'Colour themes')}
      {themes('mono', 'Mono themes')}

      <div className="te-gname">{tt('Fine tuning')}</div>
      {ROLE_GROUPS.map((g) => {
        const open = openGroups.has(g)
        const owned = ROLES.filter((r) => r.group === g && ownColour(cur, r.id)).length
        return (
        <div key={g} className={'te-group' + (open ? ' open' : '')}>
          <button type="button" className="te-gtoggle" aria-expanded={open} onClick={() => toggleGroup(g)}>
            <span className="te-gchev" aria-hidden="true">
              ▸
            </span>
            <span className="te-gtitle">{tt(g)}</span>
            {owned > 0 && <span className="te-gown">{tt('own colours') + ': ' + owned}</span>}
          </button>
          {open && ROLES.filter((r) => r.group === g).map((r) => {
            const own = ownColour(cur, r.id)
            const theirs = themeColour(base, cur, r.id)
            const value = own || theirs
            const multi = value === MULTI
            const shown = multi ? multiColours(base, r.id) : [value]
            const ratio = Math.min(...shown.map((c) => contrast(c, panel)))
            const grade = ratio >= 4.5 ? 'good' : ratio >= 3 ? 'ok' : 'bad'
            const offered = [...new Set([...(validHex(theirs) ? [theirs] : []), ...(SWATCHES[base][r.id] || [])])]
            const custom = validHex(own) && !offered.includes(own)
            // A pick that is the theme's own colour is no colour of the user's.
            const pick = (v: string) => setRole(r.id, v === theirs ? '' : v)
            return (
              <div key={r.id} className={'te-role' + (own ? ' own' : '')}>
                <div className="te-role-head">
                  <span className="te-role-name">{tt(r.en)}</span>
                  <span
                    className={'te-contrast ' + grade}
                    title={
                      grade === 'good'
                        ? tt('Reads well on the panels.')
                        : grade === 'ok'
                          ? tt('Readable on the panels in large text and marks; small text is harder.')
                          : tt('Hard to read on the panels.')
                    }
                  >
                    {(grade === 'bad' ? '⚠ ' : '') + ratio.toFixed(1) + ':1'}
                  </span>
                  <button
                    type="button"
                    className="te-undo"
                    title={tt('Back to the colour of the theme')}
                    aria-label={tt('Back to the colour of the theme')}
                    disabled={!own}
                    onClick={() => setRole(r.id, '')}
                  >
                    ↺
                  </button>
                </div>
                <div className="te-role-desc">{tt(r.desc)}</div>
                <div className="te-swatches" role="radiogroup" aria-label={tt(r.en)}>
                  {MULTI_ROLES.has(r.id) && (
                    <button
                      type="button"
                      role="radio"
                      aria-checked={multi}
                      aria-label={tt('Each its own colour')}
                      title={tt('Each its own colour')}
                      className={'te-sw te-multi' + (multi ? ' on' : '')}
                      style={{ background: 'conic-gradient(' + multiColours(base, r.id).concat(multiColours(base, r.id)[0]).join(',') + ')' }}
                      onClick={() => pick(MULTI)}
                    />
                  )}
                  {offered.map((hex) => (
                    <button
                      key={hex}
                      type="button"
                      role="radio"
                      aria-checked={value === hex}
                      aria-label={hex}
                      title={hex}
                      className={'te-sw' + (value === hex ? ' on' : '')}
                      style={{ background: hex }}
                      onClick={() => pick(hex)}
                    />
                  ))}
                  <label className={'te-sw te-custom' + (custom ? ' on' : '')} title={tt('Your own colour')} style={custom ? { background: own } : undefined}>
                    <input
                      type="color"
                      value={validHex(value) ? value : shown[0]}
                      aria-label={tt('Your own colour')}
                      onChange={(e) => setRole(r.id, e.target.value.toLowerCase(), true)}
                    />
                    {!custom && <span aria-hidden="true">+</span>}
                  </label>
                </div>
              </div>
            )
          })}
        </div>
        )
      })}

      <div className="te-actions">
        <button type="button" className="btn ghost" onClick={() => write({})} disabled={!changed}>
          {tt('reset the colours')}
        </button>
      </div>
    </div>
  )
}
